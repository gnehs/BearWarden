import type { VaultReprompt } from '../shared/vault-contract'

/** Renderer-safe metadata for one login that matches the explicitly requested browser URL. */
export interface AutofillCandidate {
  readonly id: string
  readonly name: string
  readonly username: string
  readonly hostname: string
  readonly reprompt: VaultReprompt
  readonly updatedAt: string
  /** The login stores a TOTP secret, so it can supply a one-time code. */
  readonly hasTotp: boolean
}

export interface AutofillDiscoveryResult {
  readonly generation: number
  readonly targetUrl: string
  readonly candidates: readonly AutofillCandidate[]
}

/** Main-process-only secret material. It must never cross preload or renderer IPC. */
export interface AutofillCredentials {
  readonly username: string
  readonly password: string
  /** The current TOTP code, or `null` when the login has no usable TOTP secret. */
  readonly totp: string | null
}

export interface AutofillExecutionRequest {
  readonly itemId: string
  readonly targetUrl: string
  readonly expectedGeneration: number
  readonly expectedUpdatedAt: string
}

export type AutofillAuthorizationValidator = (
  ids: readonly string[],
  state: { generation: number }
) => boolean

export type AutofillCredentialConsumer = (credentials: AutofillCredentials) => Promise<void>

/** Longest service identifier the credential provider protocol accepts or publishes. */
export const PASSWORD_PROVIDER_MAX_IDENTIFIER_LENGTH = 2048

/**
 * Metadata-only record for the macOS credential identity store. It carries no secret and is
 * shaped exactly like the native addon's `NativeCredentialIdentity`.
 */
export type CredentialProviderIdentity =
  | {
      readonly kind: 'password'
      readonly type: 'domain' | 'url'
      readonly identifier: string
      readonly user: string
      /** The login item id. */
      readonly recordIdentifier: string
      /** Larger is preferred: the item's usage count. */
      readonly rank: number
    }
  | {
      readonly kind: 'one-time-code'
      readonly type: 'domain' | 'url'
      readonly identifier: string
      /** Shown in the system suggestion: the username, or the item name without one. */
      readonly label: string
      /** The login item id. */
      readonly recordIdentifier: string
      readonly rank: number
    }
  | {
      readonly kind: 'passkey'
      readonly rpId: string
      readonly userName: string
      /** base64url */
      readonly credentialId: string
      /** base64url */
      readonly userHandle: string
      /** The login item id. */
      readonly recordIdentifier: string
      /** Larger is preferred: the item's usage count. */
      readonly rank: number
    }

export interface CredentialProviderIdentitySnapshot {
  readonly generation: number
  readonly identities: readonly CredentialProviderIdentity[]
}
