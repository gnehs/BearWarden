import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { CredentialProviderIdentity } from '../autofill'
import { VaultError } from '../vault-errors'
import { CredentialIdentitySync } from './identity-sync'

const IDENTITY: CredentialProviderIdentity = {
  kind: 'password',
  type: 'domain',
  identifier: 'example.com',
  user: 'alice',
  recordIdentifier: '0f8fad5b-d9cb-469f-a165-70867728950e',
  rank: 2
}

function harness(enabled = true): {
  sync: CredentialIdentitySync
  native: {
    getState: ReturnType<typeof vi.fn>
    replaceIdentities: ReturnType<typeof vi.fn>
    removeAllIdentities: ReturnType<typeof vi.fn>
  }
  vault: {
    listCredentialProviderIdentities: ReturnType<typeof vi.fn>
    unlockedGeneration: ReturnType<typeof vi.fn>
  }
} {
  const native = {
    getState: vi.fn(async () => ({ enabled, supportsIncrementalUpdates: true })),
    replaceIdentities: vi.fn(async () => undefined),
    removeAllIdentities: vi.fn(async () => undefined)
  }
  const vault = {
    listCredentialProviderIdentities: vi.fn(async () => ({
      generation: 4,
      identities: [IDENTITY]
    })),
    unlockedGeneration: vi.fn(async () => 4)
  }
  return { sync: new CredentialIdentitySync({ native, vault, debounceMs: 100 }), native, vault }
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => vi.useRealTimers())

async function settle(sync: CredentialIdentitySync): Promise<void> {
  await vi.advanceTimersByTimeAsync(100)
  await sync.idle()
}

describe('CredentialIdentitySync', () => {
  it('collapses a burst of changes into one replacement', async () => {
    const { sync, native } = harness()
    sync.schedule()
    await vi.advanceTimersByTimeAsync(50)
    sync.schedule()
    sync.schedule()
    await settle(sync)
    expect(native.replaceIdentities).toHaveBeenCalledOnce()
    expect(native.replaceIdentities).toHaveBeenCalledWith([IDENTITY])
  })

  it('skips the vault entirely while the provider is disabled in System Settings', async () => {
    const { sync, native, vault } = harness(false)
    sync.schedule()
    await settle(sync)
    expect(vault.listCredentialProviderIdentities).not.toHaveBeenCalled()
    expect(native.replaceIdentities).not.toHaveBeenCalled()
  })

  it('drops a snapshot whose generation changed before the write', async () => {
    const { sync, native, vault } = harness()
    vault.unlockedGeneration.mockResolvedValueOnce(5)
    sync.schedule()
    await settle(sync)
    expect(native.replaceIdentities).not.toHaveBeenCalled()
  })

  it('keeps existing identities when the vault is locked', async () => {
    const { sync, native, vault } = harness()
    vault.listCredentialProviderIdentities.mockRejectedValueOnce(new VaultError('LOCKED'))
    sync.schedule()
    await settle(sync)
    expect(native.replaceIdentities).not.toHaveBeenCalled()
    expect(native.removeAllIdentities).not.toHaveBeenCalled()
  })

  it('clears after an in-flight rebuild without letting the rebuild write afterwards', async () => {
    const { sync, native, vault } = harness()
    let release!: () => void
    vault.listCredentialProviderIdentities.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          release = () => resolve({ generation: 4, identities: [IDENTITY] })
        })
    )
    sync.schedule()
    await vi.advanceTimersByTimeAsync(100)
    await vi.waitFor(() => expect(vault.listCredentialProviderIdentities).toHaveBeenCalled())
    const cleared = sync.clear()
    release()
    await cleared
    expect(native.replaceIdentities).not.toHaveBeenCalled()
    expect(native.removeAllIdentities).toHaveBeenCalledOnce()
  })

  it('cancels a pending rebuild on clear and swallows a disabled store', async () => {
    const { sync, native } = harness()
    native.removeAllIdentities.mockRejectedValueOnce(
      Object.assign(new Error(), { code: 'disabled' })
    )
    sync.schedule()
    await expect(sync.clear()).resolves.toBeUndefined()
    await settle(sync)
    expect(native.replaceIdentities).not.toHaveBeenCalled()
  })

  it('does nothing after dispose', async () => {
    const { sync, native } = harness()
    sync.schedule()
    sync.dispose()
    sync.schedule()
    await settle(sync)
    expect(native.getState).not.toHaveBeenCalled()
  })
})
