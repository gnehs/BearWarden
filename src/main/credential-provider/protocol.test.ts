import { describe, expect, it } from 'vitest'
import {
  CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES,
  CREDENTIAL_PROVIDER_MAX_RESPONSE_BYTES,
  CredentialProviderFrameDecoder,
  encodeCredentialProviderResponse,
  parseCredentialProviderRequest,
  passkeyAssertionResponse,
  passkeyRegistrationResponse,
  serviceIdentifierToUrl
} from './protocol'

const ITEM_ID = '0f8fad5b-d9cb-469f-a165-70867728950e'

function frame(payload: string | Buffer): Buffer {
  const body = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload
  const header = Buffer.alloc(4)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

function parse(value: unknown): ReturnType<typeof parseCredentialProviderRequest> {
  return parseCredentialProviderRequest(Buffer.from(JSON.stringify(value), 'utf8'))
}

describe('credential provider frame decoder', () => {
  it('reassembles a frame split across chunks, including inside the header', () => {
    const bytes = frame('{"v":1}')
    const decoder = new CredentialProviderFrameDecoder()
    expect(decoder.push(bytes.subarray(0, 2))).toEqual({ kind: 'incomplete' })
    expect(decoder.push(bytes.subarray(2, 7))).toEqual({ kind: 'incomplete' })
    const result = decoder.push(bytes.subarray(7))
    expect(result.kind).toBe('frame')
    expect(result.kind === 'frame' && result.payload.toString('utf8')).toBe('{"v":1}')
  })

  it('rejects an oversized length before the body arrives', () => {
    const header = Buffer.alloc(4)
    header.writeUInt32BE(CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES + 1, 0)
    expect(new CredentialProviderFrameDecoder().push(header)).toEqual({ kind: 'invalid' })
  })

  it('accepts a frame at exactly the request cap', () => {
    const body = Buffer.alloc(CREDENTIAL_PROVIDER_MAX_REQUEST_BYTES, 0x20)
    expect(new CredentialProviderFrameDecoder().push(frame(body)).kind).toBe('frame')
  })

  it('rejects empty frames, trailing bytes and a second request', () => {
    expect(new CredentialProviderFrameDecoder().push(Buffer.alloc(4))).toEqual({ kind: 'invalid' })
    expect(
      new CredentialProviderFrameDecoder().push(Buffer.concat([frame('{}'), Buffer.from([0])]))
    ).toEqual({ kind: 'invalid' })
    const decoder = new CredentialProviderFrameDecoder()
    expect(decoder.push(frame('{}')).kind).toBe('frame')
    expect(decoder.push(frame('{}'))).toEqual({ kind: 'invalid' })
  })
})

describe('credential provider request parsing', () => {
  it('converts domains to https URLs, keeps URLs as given and removes duplicates', () => {
    expect(
      parse({
        v: 1,
        op: 'list',
        services: [
          { type: 'domain', identifier: 'Example.com' },
          { type: 'url', identifier: 'https://example.com/' },
          { type: 'url', identifier: 'https://login.example.com/a?b=c' }
        ]
      })
    ).toEqual({
      op: 'list',
      targetUrls: ['https://example.com/', 'https://login.example.com/a?b=c']
    })
    expect(
      parse({
        v: 1,
        op: 'credential',
        itemId: ITEM_ID,
        services: [{ type: 'domain', identifier: 'example.com' }]
      })
    ).toEqual({ op: 'credential', itemId: ITEM_ID, targetUrls: ['https://example.com/'] })
  })

  it('parses one-time code requests like their password counterparts', () => {
    const services = [{ type: 'domain', identifier: 'example.com' }]
    expect(parse({ v: 1, op: 'one-time-code-list', services })).toEqual({
      op: 'one-time-code-list',
      targetUrls: ['https://example.com/']
    })
    expect(parse({ v: 1, op: 'one-time-code', itemId: ITEM_ID, services })).toEqual({
      op: 'one-time-code',
      itemId: ITEM_ID,
      targetUrls: ['https://example.com/']
    })
    expect(parse({ v: 1, op: 'one-time-code', itemId: 'not-a-uuid', services })).toBeNull()
    expect(parse({ v: 1, op: 'one-time-code-list', itemId: ITEM_ID, services })).toBeNull()
  })

  it('drops domains that smuggle a path, credentials or query', () => {
    for (const identifier of ['example.com/path', 'user@example.com', 'example.com?x', '']) {
      expect(serviceIdentifierToUrl({ type: 'domain', identifier })).toBeNull()
    }
    expect(
      parse({ v: 1, op: 'list', services: [{ type: 'domain', identifier: 'a.test/evil' }] })
    ).toEqual({ op: 'list', targetUrls: [] })
  })

  it('rejects garbage, unknown operations, extra fields and out-of-range values', () => {
    const services = [{ type: 'domain', identifier: 'example.com' }]
    expect(parseCredentialProviderRequest(Buffer.from('not json'))).toBeNull()
    expect(parseCredentialProviderRequest(Buffer.from([0xff, 0xfe]))).toBeNull()
    expect(parse({ v: 1, op: 'delete', services })).toBeNull()
    expect(parse({ v: 2, op: 'list', services })).toBeNull()
    expect(parse({ v: 1, op: 'list', services, extra: true })).toBeNull()
    expect(parse({ v: 1, op: 'list', services: [] })).toBeNull()
    expect(parse({ v: 1, op: 'list', services: Array(9).fill(services[0]) })).toBeNull()
    expect(parse({ v: 1, op: 'list', services: Array(8).fill(services[0]) })).not.toBeNull()
    expect(
      parse({ v: 1, op: 'list', services: [{ type: 'domain', identifier: 'a'.repeat(2049) }] })
    ).toBeNull()
    expect(parse({ v: 1, op: 'list', services: [{ type: 'app', identifier: 'x' }] })).toBeNull()
    expect(parse({ v: 1, op: 'credential', itemId: 'not-a-uuid', services })).toBeNull()
    expect(parse({ v: 1, op: 'credential', services })).toBeNull()
  })
})

describe('credential provider passkey request parsing', () => {
  const b64 = (bytes: number[] | Buffer): string => Buffer.from(bytes).toString('base64url')
  const hash = b64(Buffer.alloc(32, 7))
  const get = (overrides: Record<string, unknown> = {}): unknown => ({
    v: 1,
    op: 'passkey-get',
    rpId: 'example.com',
    clientDataHash: hash,
    allowCredentialIds: [b64([1, 2])],
    userVerification: 'preferred',
    ...overrides
  })
  const create = (overrides: Record<string, unknown> = {}): unknown => ({
    v: 1,
    op: 'passkey-create',
    rpId: 'example.com',
    clientDataHash: hash,
    userName: 'alice',
    userDisplayName: 'Alice',
    userHandle: b64([3]),
    excludeCredentialIds: [],
    algorithms: [-7],
    userVerification: 'required',
    ...overrides
  })

  it('decodes base64url fields', () => {
    expect(parse(get())).toEqual({
      v: 1,
      op: 'passkey-get',
      rpId: 'example.com',
      clientDataHash: Uint8Array.from(Buffer.alloc(32, 7)),
      allowCredentialIds: [Uint8Array.from([1, 2])],
      userVerification: 'preferred'
    })
    const withoutDisplayName = create() as Record<string, unknown>
    delete withoutDisplayName.userDisplayName
    expect(parse(withoutDisplayName)).toMatchObject({
      op: 'passkey-create',
      userHandle: Uint8Array.from([3]),
      algorithms: [-7]
    })
    expect(parse(create({ algorithms: [-257] }))).toMatchObject({ algorithms: [-257] })
  })

  it('enforces the binary bounds and the 64-entry list cap', () => {
    expect(parse(get({ clientDataHash: b64(Buffer.alloc(31)) }))).toBeNull()
    expect(parse(get({ clientDataHash: `${hash}=` }))).toBeNull()
    expect(parse(get({ clientDataHash: Buffer.alloc(32).toString('base64') + '+' }))).toBeNull()
    expect(parse(get({ allowCredentialIds: [''] }))).toBeNull()
    expect(parse(get({ allowCredentialIds: [b64(Buffer.alloc(1024))] }))).toBeNull()
    expect(parse(get({ allowCredentialIds: [b64(Buffer.alloc(1023))] }))).not.toBeNull()
    expect(parse(get({ allowCredentialIds: Array(65).fill(b64([1])) }))).toBeNull()
    expect(parse(get({ allowCredentialIds: Array(64).fill(b64([1])) }))).not.toBeNull()
    expect(parse(create({ userHandle: b64(Buffer.alloc(65)) }))).toBeNull()
    expect(parse(create({ userHandle: '' }))).toBeNull()
    expect(parse(create({ algorithms: Array(65).fill(-7) }))).toBeNull()
    expect(parse(create({ algorithms: [-7.5] }))).toBeNull()
  })

  it('rejects unknown verification values, missing names and extra fields', () => {
    expect(parse(get({ userVerification: 'always' }))).toBeNull()
    expect(parse(get({ origin: 'https://example.com' }))).toBeNull()
    expect(parse(create({ userName: '' }))).toBeNull()
    expect(parse(create({ excludeCredentialIds: undefined }))).toBeNull()
  })
})

describe('credential provider response encoding', () => {
  it('encodes passkey results as unpadded base64url without clientDataJSON', () => {
    const assertion = passkeyAssertionResponse({
      type: 'public-key',
      credentialId: Uint8Array.from([0xfb, 0xff]),
      rawId: Uint8Array.from([0xfb, 0xff]),
      authenticatorData: Uint8Array.from([1]),
      signature: Uint8Array.from([2, 3]),
      userHandle: null
    })
    expect(assertion).toEqual({
      ok: true,
      passkeyAssertion: {
        credentialId: '-_8',
        userHandle: '',
        authenticatorData: 'AQ',
        signature: 'AgM'
      }
    })
    expect(
      passkeyRegistrationResponse({
        type: 'public-key',
        credentialId: Uint8Array.from([1]),
        rawId: Uint8Array.from([1]),
        attestationObject: Uint8Array.from([4]),
        authenticatorData: Uint8Array.from([5]),
        publicKey: Uint8Array.from([6]),
        publicKeyAlgorithm: -7,
        alg: -7
      })
    ).toEqual({ ok: true, passkeyRegistration: { credentialId: 'AQ', attestationObject: 'BA' } })
  })

  it('frames the versioned JSON body with a big-endian length', () => {
    const encoded = encodeCredentialProviderResponse({ ok: false, error: 'locked' })!
    expect(encoded.readUInt32BE(0)).toBe(encoded.length - 4)
    expect(JSON.parse(encoded.subarray(4).toString('utf8'))).toEqual({
      v: 1,
      ok: false,
      error: 'locked'
    })
  })

  it('refuses a body larger than the response cap', () => {
    const name = 'x'.repeat(CREDENTIAL_PROVIDER_MAX_RESPONSE_BYTES)
    expect(
      encodeCredentialProviderResponse({
        ok: true,
        items: [{ id: ITEM_ID, name, username: '', reprompt: false }]
      })
    ).toBeNull()
  })
})
