import type { CredentialProviderIdentitySnapshot } from '../autofill'
import { VaultError } from '../vault-errors'
import type { CredentialProviderNative } from './native'

const DEFAULT_DEBOUNCE_MS = 1_000

export interface IdentitySyncVault {
  listCredentialProviderIdentities(): Promise<CredentialProviderIdentitySnapshot>
  unlockedGeneration(): Promise<number>
}

export interface CredentialIdentitySyncOptions {
  readonly native: Pick<
    CredentialProviderNative,
    'getState' | 'replaceIdentities' | 'removeAllIdentities'
  >
  readonly vault: IdentitySyncVault
  readonly debounceMs?: number
}

function isExpected(error: unknown): boolean {
  if (error instanceof VaultError) return error.code === 'LOCKED'
  return (error as { code?: unknown } | null)?.code === 'disabled'
}

/**
 * Keeps the system credential identity store in step with the unlocked vault. Every native call
 * runs on one queue, and `clear` invalidates any rebuild that started before it.
 */
export class CredentialIdentitySync {
  private timer: ReturnType<typeof setTimeout> | null = null
  private queue: Promise<void> = Promise.resolve()
  private epoch = 0
  private disposed = false

  constructor(private readonly options: CredentialIdentitySyncOptions) {}

  /** Rebuilds after unlock, mutation or sync. Bursts collapse into one rebuild. */
  schedule(): void {
    if (this.disposed) return
    if (this.timer) clearTimeout(this.timer)
    this.timer = setTimeout(() => {
      this.timer = null
      const epoch = this.epoch
      void this.enqueue(() => this.rebuild(epoch))
    }, this.options.debounceMs ?? DEFAULT_DEBOUNCE_MS)
  }

  /** Removes every identity, for sign-out or a switch to another account's vault. */
  clear(): Promise<void> {
    this.cancelScheduled()
    this.epoch += 1
    if (this.disposed) return this.queue
    return this.enqueue(() => this.options.native.removeAllIdentities())
  }

  dispose(): void {
    this.cancelScheduled()
    this.epoch += 1
    this.disposed = true
  }

  /** Resolves once queued native work has settled. */
  idle(): Promise<void> {
    return this.queue
  }

  private cancelScheduled(): void {
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
  }

  private enqueue(task: () => Promise<void>): Promise<void> {
    this.queue = this.queue.then(task).catch((error: unknown) => {
      if (!isExpected(error)) console.error('[credential-provider] identity store update failed')
    })
    return this.queue
  }

  private async rebuild(epoch: number): Promise<void> {
    if (epoch !== this.epoch) return
    const { enabled } = await this.options.native.getState()
    if (!enabled || epoch !== this.epoch) return
    const snapshot = await this.options.vault.listCredentialProviderIdentities()
    if (epoch !== this.epoch) return
    if ((await this.options.vault.unlockedGeneration()) !== snapshot.generation) return
    if (epoch !== this.epoch) return
    await this.options.native.replaceIdentities(snapshot.identities)
  }
}
