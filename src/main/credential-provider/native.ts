import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import type { CredentialProviderIdentity } from '../autofill'

export const CREDENTIAL_PROVIDER_APP_GROUP = 'B9L8C6DP9L.net.gnehs.bearwarden'
export const CREDENTIAL_PROVIDER_PEER_REQUIREMENT =
  'identifier "net.gnehs.bearwarden.credential-provider" and anchor apple generic and certificate leaf[subject.OU] = "B9L8C6DP9L"'
const ADDON_FILE_NAME = 'credential-provider.node'

export type NativeCredentialIdentity = CredentialProviderIdentity

/** The `credential-provider.node` addon. Promise rejections carry `code` `disabled` or `internal`. */
export interface CredentialProviderNative {
  getState(): Promise<{ enabled: boolean; supportsIncrementalUpdates: boolean }>
  replaceIdentities(identities: readonly NativeCredentialIdentity[]): Promise<void>
  removeAllIdentities(): Promise<void>
  /** Uses LOCAL_PEERTOKEN to check the peer has our UID and satisfies `requirement`. */
  verifyPeer(fd: number, requirement: string): boolean
}

export function credentialProviderSocketPath(home: string = homedir()): string {
  return join(
    home,
    'Library',
    'Group Containers',
    CREDENTIAL_PROVIDER_APP_GROUP,
    // sun_path holds 104 bytes; a short name leaves room for long account names.
    'cp.sock'
  )
}

function isCredentialProviderNative(value: unknown): value is CredentialProviderNative {
  if (!value || typeof value !== 'object') return false
  const candidate = value as Record<string, unknown>
  return (
    typeof candidate.getState === 'function' &&
    typeof candidate.replaceIdentities === 'function' &&
    typeof candidate.removeAllIdentities === 'function' &&
    typeof candidate.verifyPeer === 'function'
  )
}

export interface CredentialProviderNativeEnvironment {
  readonly platform: NodeJS.Platform
  /** Development Electron lacks the provider entitlement, so only packaged builds load the addon. */
  readonly isPackaged: boolean
  readonly resourcesPath: string
}

/** Returns the addon, or `null` when the feature is unavailable. Never throws. */
export function loadCredentialProviderNative(
  environment: CredentialProviderNativeEnvironment
): CredentialProviderNative | null {
  if (environment.platform !== 'darwin' || !environment.isPackaged) return null
  const path = join(environment.resourcesPath, ADDON_FILE_NAME)
  try {
    if (!existsSync(path)) return null
    const module = { exports: {} as unknown }
    process.dlopen(module, path)
    if (isCredentialProviderNative(module.exports)) return module.exports
    console.error('[credential-provider] addon has an unexpected shape')
  } catch {
    console.error('[credential-provider] addon failed to load')
  }
  return null
}
