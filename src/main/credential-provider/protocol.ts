import { z } from 'zod'
import { PASSWORD_PROVIDER_MAX_IDENTIFIER_LENGTH } from '../autofill'
import { UUID_PATTERN } from '../validation-primitives'

export const CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES = 16 * 1024
export const CREDENTIAL_PROVIDER_MAX_RESPONSE_BYTES = 256 * 1024
export const CREDENTIAL_PROVIDER_MAX_SERVICES = 8
export const CREDENTIAL_PROVIDER_MAX_LIST_ITEMS = 50
const FRAME_HEADER_BYTES = 4

const serviceIdentifierSchema = z.strictObject({
  type: z.enum(['domain', 'url']),
  identifier: z.string().min(1).max(PASSWORD_PROVIDER_MAX_IDENTIFIER_LENGTH)
})
const servicesSchema = z.array(serviceIdentifierSchema).min(1).max(CREDENTIAL_PROVIDER_MAX_SERVICES)
const requestSchema = z.discriminatedUnion('op', [
  z.strictObject({ v: z.literal(1), op: z.literal('list'), services: servicesSchema }),
  z.strictObject({
    v: z.literal(1),
    op: z.literal('credential'),
    itemId: z.string().regex(UUID_PATTERN),
    services: servicesSchema
  })
])

type ServiceIdentifier = z.infer<typeof serviceIdentifierSchema>

/**
 * A validated request with its services already converted to the URLs AutoFill discovery takes.
 * Services that cannot name a web page are dropped, so `targetUrls` may be empty.
 */
export type CredentialProviderRequest =
  | { readonly op: 'list'; readonly targetUrls: readonly string[] }
  | { readonly op: 'credential'; readonly itemId: string; readonly targetUrls: readonly string[] }

export type CredentialProviderErrorCode =
  'locked' | 'not-found' | 'reprompt-required' | 'invalid-request' | 'unavailable'

export interface CredentialProviderListItem {
  readonly id: string
  readonly name: string
  readonly username: string
  readonly reprompt: boolean
}

export type CredentialProviderResponse =
  | { readonly ok: true; readonly items: readonly CredentialProviderListItem[] }
  | {
      readonly ok: true
      readonly credential: { readonly username: string; readonly password: string }
    }
  | { readonly ok: false; readonly error: CredentialProviderErrorCode }

/** `domain` becomes `https://<domain>/`; anything that is not a bare host is not a domain. */
export function serviceIdentifierToUrl(service: ServiceIdentifier): string | null {
  if (service.type === 'url') return service.identifier
  let parsed: URL
  try {
    parsed = new URL(`https://${service.identifier}/`)
  } catch {
    return null
  }
  if (
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== '/' ||
    parsed.search ||
    parsed.hash
  ) {
    return null
  }
  return parsed.toString()
}

const utf8 = new TextDecoder('utf-8', { fatal: true })

/** Parses one request payload. Any malformed input yields `null`, answered as `invalid-request`. */
export function parseCredentialProviderRequest(
  payload: Uint8Array
): CredentialProviderRequest | null {
  let json: unknown
  try {
    json = JSON.parse(utf8.decode(payload))
  } catch {
    return null
  }
  const result = requestSchema.safeParse(json)
  if (!result.success) return null
  const targetUrls = [
    ...new Set(
      result.data.services.flatMap((service) => {
        const url = serviceIdentifierToUrl(service)
        return url === null ? [] : [url]
      })
    )
  ]
  return result.data.op === 'list'
    ? { op: 'list', targetUrls }
    : { op: 'credential', itemId: result.data.itemId, targetUrls }
}

/** Frames a response, or returns `null` when it would exceed the response cap. */
export function encodeCredentialProviderResponse(
  response: CredentialProviderResponse
): Buffer | null {
  const body = Buffer.from(JSON.stringify({ v: 1, ...response }), 'utf8')
  if (body.length > CREDENTIAL_PROVIDER_MAX_RESPONSE_BYTES) return null
  const header = Buffer.alloc(FRAME_HEADER_BYTES)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

export type FrameDecodeResult =
  | { readonly kind: 'incomplete' }
  | { readonly kind: 'frame'; readonly payload: Buffer }
  | { readonly kind: 'invalid' }

/**
 * Accumulates exactly one length-prefixed request. The length is checked before the body is
 * buffered, and bytes past the single frame are a protocol violation.
 */
export class CredentialProviderFrameDecoder {
  private buffered = Buffer.alloc(0)
  private done = false

  push(chunk: Buffer): FrameDecodeResult {
    if (this.done) return { kind: 'invalid' }
    this.buffered = Buffer.concat([this.buffered, chunk])
    if (this.buffered.length < FRAME_HEADER_BYTES) return { kind: 'incomplete' }
    const length = this.buffered.readUInt32BE(0)
    if (length === 0 || length > CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES) return this.fail()
    const frameLength = FRAME_HEADER_BYTES + length
    if (this.buffered.length < frameLength) return { kind: 'incomplete' }
    if (this.buffered.length > frameLength) return this.fail()
    this.done = true
    const payload = this.buffered.subarray(FRAME_HEADER_BYTES)
    this.buffered = Buffer.alloc(0)
    return { kind: 'frame', payload }
  }

  private fail(): FrameDecodeResult {
    this.done = true
    this.buffered = Buffer.alloc(0)
    return { kind: 'invalid' }
  }
}
