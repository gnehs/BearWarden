import { z } from 'zod'
import { PASSWORD_PROVIDER_MAX_IDENTIFIER_LENGTH } from '../autofill'
import type { PasskeyAssertion, PasskeyRegistration } from '../passkey-ceremony-service'
import { UUID_PATTERN } from '../validation-primitives'

export const CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES = 16 * 1024
export const CREDENTIAL_PROVIDER_MAX_RESPONSE_BYTES = 256 * 1024
export const CREDENTIAL_PROVIDER_MAX_SERVICES = 8
export const CREDENTIAL_PROVIDER_MAX_LIST_ITEMS = 50
export const CREDENTIAL_PROVIDER_MAX_PASSKEY_LIST = 64
const FRAME_HEADER_BYTES = 4
const PASSKEY_CLIENT_DATA_HASH_BYTES = 32
const PASSKEY_MAX_CREDENTIAL_ID_BYTES = 1023
const PASSKEY_MAX_USER_HANDLE_BYTES = 64
const PASSKEY_MAX_RP_ID_LENGTH = 253
const PASSKEY_MAX_TEXT_LENGTH = 1024
const BASE64URL = /^[A-Za-z0-9_-]+$/u

const serviceIdentifierSchema = z.strictObject({
  type: z.enum(['domain', 'url']),
  identifier: z.string().min(1).max(PASSWORD_PROVIDER_MAX_IDENTIFIER_LENGTH)
})
const servicesSchema = z.array(serviceIdentifierSchema).min(1).max(CREDENTIAL_PROVIDER_MAX_SERVICES)

/** Unpadded base64url that decodes to `min`–`max` bytes and round-trips exactly. */
function base64UrlBytes(min: number, max: number): z.ZodType<Uint8Array, string> {
  return z
    .string()
    .min(1)
    .max(Math.ceil((max * 4) / 3))
    .regex(BASE64URL)
    .transform((value, context) => {
      const bytes = Buffer.from(value, 'base64url')
      if (bytes.length < min || bytes.length > max || bytes.toString('base64url') !== value) {
        context.addIssue({ code: 'custom', message: 'base64url' })
        return z.NEVER
      }
      return Uint8Array.from(bytes)
    })
}

const passkeyCredentialIdsSchema = z
  .array(base64UrlBytes(1, PASSKEY_MAX_CREDENTIAL_ID_BYTES))
  .max(CREDENTIAL_PROVIDER_MAX_PASSKEY_LIST)
const passkeyFields = {
  v: z.literal(1),
  rpId: z.string().min(1).max(PASSKEY_MAX_RP_ID_LENGTH),
  clientDataHash: base64UrlBytes(PASSKEY_CLIENT_DATA_HASH_BYTES, PASSKEY_CLIENT_DATA_HASH_BYTES),
  userVerification: z.enum(['required', 'preferred', 'discouraged'])
}
const passkeyGetSchema = z.strictObject({
  ...passkeyFields,
  op: z.literal('passkey-get'),
  allowCredentialIds: passkeyCredentialIdsSchema
})
const passkeyCreateSchema = z.strictObject({
  ...passkeyFields,
  op: z.literal('passkey-create'),
  userName: z.string().min(1).max(PASSKEY_MAX_TEXT_LENGTH),
  userDisplayName: z.string().max(PASSKEY_MAX_TEXT_LENGTH).optional(),
  userHandle: base64UrlBytes(1, PASSKEY_MAX_USER_HANDLE_BYTES),
  excludeCredentialIds: passkeyCredentialIdsSchema,
  // Any COSE identifier is well-formed here; lacking ES256 is `unsupported`, not malformed.
  algorithms: z.array(z.number().int()).max(CREDENTIAL_PROVIDER_MAX_PASSKEY_LIST)
})

const itemIdSchema = z.string().regex(UUID_PATTERN)
const requestSchema = z.discriminatedUnion('op', [
  z.strictObject({ v: z.literal(1), op: z.literal('list'), services: servicesSchema }),
  z.strictObject({
    v: z.literal(1),
    op: z.literal('credential'),
    itemId: itemIdSchema,
    services: servicesSchema
  }),
  z.strictObject({
    v: z.literal(1),
    op: z.literal('one-time-code-list'),
    services: servicesSchema
  }),
  z.strictObject({
    v: z.literal(1),
    op: z.literal('one-time-code'),
    itemId: itemIdSchema,
    services: servicesSchema
  }),
  passkeyGetSchema,
  passkeyCreateSchema
])

/** A shape-checked `passkey-get` with binary fields decoded; semantics are checked when bound. */
export type AuthenticationServicesPasskeyGetPayload = z.output<typeof passkeyGetSchema>
/** A shape-checked `passkey-create` with binary fields decoded; semantics are checked when bound. */
export type AuthenticationServicesPasskeyCreatePayload = z.output<typeof passkeyCreateSchema>

type ServiceIdentifier = z.infer<typeof serviceIdentifierSchema>

/**
 * A validated request with its services already converted to the URLs AutoFill discovery takes.
 * Services that cannot name a web page are dropped, so `targetUrls` may be empty.
 */
export type CredentialProviderRequest =
  | { readonly op: 'list' | 'one-time-code-list'; readonly targetUrls: readonly string[] }
  | {
      readonly op: 'credential' | 'one-time-code'
      readonly itemId: string
      readonly targetUrls: readonly string[]
    }
  | AuthenticationServicesPasskeyGetPayload
  | AuthenticationServicesPasskeyCreatePayload

export type CredentialProviderErrorCode =
  | 'locked'
  | 'not-found'
  | 'reprompt-required'
  | 'invalid-request'
  | 'unavailable'
  /** The user declined in BearWarden or user verification failed. */
  | 'cancelled'
  | 'unsupported'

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
  | { readonly ok: true; readonly oneTimeCode: { readonly code: string } }
  | {
      readonly ok: true
      readonly passkeyAssertion: {
        readonly credentialId: string
        readonly userHandle: string
        readonly authenticatorData: string
        readonly signature: string
      }
    }
  | {
      readonly ok: true
      readonly passkeyRegistration: {
        readonly credentialId: string
        readonly attestationObject: string
      }
    }
  | { readonly ok: false; readonly error: CredentialProviderErrorCode }

const base64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url')

/** A credential stored without a user handle answers with an empty one (zero bytes). */
export function passkeyAssertionResponse(assertion: PasskeyAssertion): CredentialProviderResponse {
  return {
    ok: true,
    passkeyAssertion: {
      credentialId: base64Url(assertion.credentialId),
      userHandle: base64Url(assertion.userHandle ?? new Uint8Array()),
      authenticatorData: base64Url(assertion.authenticatorData),
      signature: base64Url(assertion.signature)
    }
  }
}

export function passkeyRegistrationResponse(
  registration: PasskeyRegistration
): CredentialProviderResponse {
  return {
    ok: true,
    passkeyRegistration: {
      credentialId: base64Url(registration.credentialId),
      attestationObject: base64Url(registration.attestationObject)
    }
  }
}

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
  if (result.data.op === 'passkey-get' || result.data.op === 'passkey-create') return result.data
  const targetUrls = [
    ...new Set(
      result.data.services.flatMap((service) => {
        const url = serviceIdentifierToUrl(service)
        return url === null ? [] : [url]
      })
    )
  ]
  return 'itemId' in result.data
    ? { op: result.data.op, itemId: result.data.itemId, targetUrls }
    : { op: result.data.op, targetUrls }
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
