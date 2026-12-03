import { validatePasskeyOrigin } from '../passkey-origin-validation'
import {
  canonicalRequestDigest,
  PasskeyIngressError,
  validateTransportContext,
  type PasskeyIngressErrorCode,
  type PasskeyIngressPeer,
  type PasskeyIngressTransportContext
} from '../passkey-ingress'
import type {
  PasskeyCeremonyCreateRequest,
  PasskeyCeremonyGetRequest
} from '../passkey-ceremony-service'
import { normalizePasskeyRpId } from '../vault/passkey-parsing'
import type {
  AuthenticationServicesPasskeyCreatePayload,
  AuthenticationServicesPasskeyGetPayload
} from './protocol'

export const AUTHENTICATION_SERVICES_PASSKEY_PROVIDER = 'macos-authentication-services'
const ES256_ALGORITHM = -7

function fail(code: PasskeyIngressErrorCode): never {
  throw new PasskeyIngressError(code)
}

function frozenBytes(bytes: Uint8Array): readonly number[] {
  return Object.freeze(Array.from(bytes))
}

/** The system already tied the website to this RP ID; only the vault's RP ID syntax is checked. */
function canonicalRelyingParty(rpId: string): { rpId: string; origin: string } {
  try {
    const validated = validatePasskeyOrigin({
      origin: `https://${normalizePasskeyRpId(rpId)}`,
      rpId
    })
    return { rpId: validated.rpId, origin: validated.origin }
  } catch {
    return fail('INVALID_PAYLOAD')
  }
}

function credentialIds(ids: readonly Uint8Array[]): readonly (readonly number[])[] {
  const unique = new Map(ids.map((id) => [Buffer.from(id).toString('base64url'), id]))
  return Object.freeze([...unique.values()].map(frozenBytes))
}

function displayText(value: string): string {
  if (/\p{Cc}/u.test(value)) fail('INVALID_PAYLOAD')
  return value
}

const base64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url')

function requestDigest(
  peer: PasskeyIngressPeer,
  kind: 'create' | 'get',
  rpId: string,
  fields: Record<string, unknown>
): readonly number[] {
  return canonicalRequestDigest({
    version: 1,
    provider: AUTHENTICATION_SERVICES_PASSKEY_PROVIDER,
    peer,
    kind,
    rpId,
    ...fields
  })
}

export function bindAuthenticationServicesPasskeyRequest(
  payload: AuthenticationServicesPasskeyCreatePayload,
  transport: PasskeyIngressTransportContext
): PasskeyCeremonyCreateRequest
export function bindAuthenticationServicesPasskeyRequest(
  payload: AuthenticationServicesPasskeyGetPayload,
  transport: PasskeyIngressTransportContext
): PasskeyCeremonyGetRequest
/**
 * Binds a passkey request the AutoFill extension relayed from AuthenticationServices. Unlike
 * `bindPasskeyIngressRequest` there is no clientDataJSON: the system built it, checked the
 * website against the RP ID, and hands over only its hash. The coordinator's origin, challenge
 * and RP name are therefore derived from the RP ID and that hash.
 */
export function bindAuthenticationServicesPasskeyRequest(
  payload: AuthenticationServicesPasskeyCreatePayload | AuthenticationServicesPasskeyGetPayload,
  transport: PasskeyIngressTransportContext
): PasskeyCeremonyCreateRequest | PasskeyCeremonyGetRequest {
  const peer = validateTransportContext(transport)
  const { rpId, origin } = canonicalRelyingParty(payload.rpId)
  const clientDataHash = frozenBytes(payload.clientDataHash)
  const common = {
    peer,
    signal: transport.signal,
    clientDataHash,
    challenge: clientDataHash,
    origin,
    rpId,
    userVerification: payload.userVerification,
    consent: 'preselected' as const
  }

  if (payload.op === 'passkey-get') {
    const allowCredentialIds = credentialIds(payload.allowCredentialIds)
    return Object.freeze({
      ...common,
      kind: 'get' as const,
      allowCredentialIds,
      requestDigest: requestDigest(peer, 'get', rpId, {
        clientDataHash: base64Url(payload.clientDataHash),
        allowCredentialIds: allowCredentialIds.map((id) => base64Url(Uint8Array.from(id))),
        userVerification: payload.userVerification
      })
    })
  }

  if (!payload.algorithms.includes(ES256_ALGORITHM)) fail('UNSUPPORTED_OPTION')
  const userName = displayText(payload.userName)
  const displayName = displayText(payload.userDisplayName || userName)
  const excludeCredentialIds = credentialIds(payload.excludeCredentialIds)
  return Object.freeze({
    ...common,
    kind: 'create' as const,
    rpName: rpId,
    user: Object.freeze({ id: frozenBytes(payload.userHandle), name: userName, displayName }),
    // AuthenticationServices passkeys are always discoverable.
    discoverable: true,
    excludeCredentialIds,
    requestDigest: requestDigest(peer, 'create', rpId, {
      clientDataHash: base64Url(payload.clientDataHash),
      userName,
      userDisplayName: displayName,
      userHandle: base64Url(payload.userHandle),
      excludeCredentialIds: excludeCredentialIds.map((id) => base64Url(Uint8Array.from(id))),
      userVerification: payload.userVerification
    })
  })
}
