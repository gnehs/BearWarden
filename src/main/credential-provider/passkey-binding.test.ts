import { describe, expect, it } from 'vitest'
import type { PasskeyIngressTransportContext } from '../passkey-ingress'
import { bindAuthenticationServicesPasskeyRequest } from './passkey-binding'
import type {
  AuthenticationServicesPasskeyCreatePayload,
  AuthenticationServicesPasskeyGetPayload
} from './protocol'

const HASH = Uint8Array.from({ length: 32 }, (_, index) => index)
const ID_A = Uint8Array.from([1, 2, 3])
const ID_B = Uint8Array.from([4, 5])

function transport(
  signal: AbortSignal = new AbortController().signal
): PasskeyIngressTransportContext {
  return { provider: 'macos-authentication-services', binding: 'connection-1', epoch: 5, signal }
}

function getPayload(
  overrides: Partial<AuthenticationServicesPasskeyGetPayload> = {}
): AuthenticationServicesPasskeyGetPayload {
  return {
    v: 1,
    op: 'passkey-get',
    rpId: 'example.com',
    clientDataHash: HASH,
    allowCredentialIds: [ID_A],
    userVerification: 'preferred',
    ...overrides
  }
}

function createPayload(
  overrides: Partial<AuthenticationServicesPasskeyCreatePayload> = {}
): AuthenticationServicesPasskeyCreatePayload {
  return {
    v: 1,
    op: 'passkey-create',
    rpId: 'example.com',
    clientDataHash: HASH,
    userName: 'alice',
    userDisplayName: 'Alice',
    userHandle: Uint8Array.from([9, 9]),
    excludeCredentialIds: [ID_B],
    algorithms: [-7],
    userVerification: 'required',
    ...overrides
  }
}

describe('bindAuthenticationServicesPasskeyRequest', () => {
  it('derives origin, challenge and RP name from the RP ID and the system hash', () => {
    const request = bindAuthenticationServicesPasskeyRequest(createPayload(), transport())
    expect(request).toMatchObject({
      kind: 'create',
      peer: { provider: 'macos-authentication-services', binding: 'connection-1', epoch: 5 },
      origin: 'https://example.com',
      rpId: 'example.com',
      rpName: 'example.com',
      clientDataHash: [...HASH],
      challenge: [...HASH],
      user: { id: [9, 9], name: 'alice', displayName: 'Alice' },
      discoverable: true,
      excludeCredentialIds: [[4, 5]],
      userVerification: 'required'
    })
    expect(request.requestDigest).toHaveLength(32)
  })

  it('falls back to the user name when the display name is missing or empty', () => {
    const withoutDisplayName = createPayload()
    delete withoutDisplayName.userDisplayName
    for (const payload of [withoutDisplayName, createPayload({ userDisplayName: '' })]) {
      expect(bindAuthenticationServicesPasskeyRequest(payload, transport()).user.displayName).toBe(
        'alice'
      )
    }
  })

  it('keeps an empty allow list as a discoverable request and removes duplicate IDs', () => {
    expect(
      bindAuthenticationServicesPasskeyRequest(getPayload({ allowCredentialIds: [] }), transport())
        .allowCredentialIds
    ).toEqual([])
    expect(
      bindAuthenticationServicesPasskeyRequest(
        getPayload({ allowCredentialIds: [ID_A, Uint8Array.from(ID_A), ID_B] }),
        transport()
      ).allowCredentialIds
    ).toEqual([
      [1, 2, 3],
      [4, 5]
    ])
  })

  it('binds every request field into the digest', () => {
    const digest = (payload: AuthenticationServicesPasskeyGetPayload): readonly number[] =>
      bindAuthenticationServicesPasskeyRequest(payload, transport()).requestDigest
    const base = digest(getPayload())
    expect(digest(getPayload())).toEqual(base)
    expect(digest(getPayload({ userVerification: 'required' }))).not.toEqual(base)
    expect(digest(getPayload({ allowCredentialIds: [ID_B] }))).not.toEqual(base)
    expect(digest(getPayload({ clientDataHash: HASH.map((byte) => byte ^ 1) }))).not.toEqual(base)
  })

  it('rejects an RP ID the vault would not store', () => {
    for (const rpId of ['Example.com', 'com', '192.168.0.1', 'exa mple.com', 'example.com.']) {
      expect(() =>
        bindAuthenticationServicesPasskeyRequest(getPayload({ rpId }), transport())
      ).toThrow(expect.objectContaining({ code: 'INVALID_PAYLOAD' }))
    }
  })

  it('reports a registration without ES256 as unsupported', () => {
    for (const algorithms of [[-257], []]) {
      expect(() =>
        bindAuthenticationServicesPasskeyRequest(createPayload({ algorithms }), transport())
      ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_OPTION' }))
    }
  })

  it('rejects control characters in names and a connection that already closed', () => {
    expect(() =>
      bindAuthenticationServicesPasskeyRequest(
        createPayload({ userName: 'ali\u0000ce' }),
        transport()
      )
    ).toThrow(expect.objectContaining({ code: 'INVALID_PAYLOAD' }))
    const closed = new AbortController()
    closed.abort()
    expect(() =>
      bindAuthenticationServicesPasskeyRequest(getPayload(), transport(closed.signal))
    ).toThrow(expect.objectContaining({ code: 'PEER_DISCONNECTED' }))
  })
})
