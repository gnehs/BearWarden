import { randomUUID } from 'node:crypto'
import { chmod, lstat, mkdir, unlink } from 'node:fs/promises'
import { createServer, type Server, type Socket } from 'node:net'
import { dirname } from 'node:path'
import type {
  AutofillAuthorizationValidator,
  AutofillCredentialConsumer,
  AutofillCredentials,
  AutofillDiscoveryResult,
  AutofillExecutionRequest
} from '../autofill'
import type {
  PasskeyAssertion,
  PasskeyCeremonyCreateRequest,
  PasskeyCeremonyGetRequest,
  PasskeyRegistration
} from '../passkey-ceremony-service'
import { PasskeyIngressError } from '../passkey-ingress'
import { PasskeyRequestCoordinatorError } from '../passkey-request-coordinator'
import { VaultError } from '../vault-errors'
import {
  AUTHENTICATION_SERVICES_PASSKEY_PROVIDER,
  bindAuthenticationServicesPasskeyRequest
} from './passkey-binding'
import {
  CREDENTIAL_PROVIDER_MAX_LIST_ITEMS,
  CredentialProviderFrameDecoder,
  encodeCredentialProviderResponse,
  parseCredentialProviderRequest,
  passkeyAssertionResponse,
  passkeyRegistrationResponse,
  type AuthenticationServicesPasskeyCreatePayload,
  type AuthenticationServicesPasskeyGetPayload,
  type CredentialProviderErrorCode,
  type CredentialProviderListItem,
  type CredentialProviderRequest,
  type CredentialProviderResponse
} from './protocol'

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000
/** The user picks and verifies in BearWarden's main window, so passkeys get longer. */
export const PASSKEY_PROVIDER_REQUEST_TIMEOUT_MS = 180_000
const DEFAULT_MAX_CONNECTIONS = 8

export interface CredentialProviderVault {
  discoverAutofillCandidates(targetUrl: string): Promise<AutofillDiscoveryResult>
  performAutofill(
    request: AutofillExecutionRequest,
    validateAuthorization: AutofillAuthorizationValidator,
    consume: AutofillCredentialConsumer
  ): Promise<void>
}

/** The passkey ceremony, which shows the approval dialog and runs user verification. */
export interface CredentialProviderPasskeys {
  register(request: PasskeyCeremonyCreateRequest): Promise<PasskeyRegistration>
  assert(request: PasskeyCeremonyGetRequest): Promise<PasskeyAssertion>
}

type PasskeyPayload =
  AuthenticationServicesPasskeyGetPayload | AuthenticationServicesPasskeyCreatePayload

export interface CredentialProviderServerOptions {
  readonly socketPath: string
  readonly vault: CredentialProviderVault
  readonly passkeys: CredentialProviderPasskeys
  /** Checks the connected peer's UID and code signature; the requirement is bound by the caller. */
  readonly verifyPeer: (fd: number) => boolean
  /** Brings the main window forward so the user can unlock for a waiting AutoFill request. */
  readonly focusMainWindowForUnlock: () => void
  /** Deadline for password requests. */
  readonly requestTimeoutMs?: number
  readonly passkeyRequestTimeoutMs?: number
  readonly maxConnections?: number
}

const failure = (error: CredentialProviderErrorCode): CredentialProviderResponse => ({
  ok: false,
  error
})

function socketFd(socket: Socket): number | null {
  const fd = (socket as unknown as { _handle?: { fd?: unknown } })._handle?.fd
  return typeof fd === 'number' && fd >= 0 ? fd : null
}

function isVaultErrorCode(error: unknown, code: VaultError['code']): boolean {
  return error instanceof VaultError && error.code === code
}

function isPasskeyPayload(request: CredentialProviderRequest): request is PasskeyPayload {
  return request.op === 'passkey-get' || request.op === 'passkey-create'
}

function errorResponse(error: unknown): CredentialProviderResponse {
  if (error instanceof PasskeyIngressError) {
    switch (error.code) {
      case 'UNSUPPORTED_OPTION':
        return failure('unsupported')
      case 'INVALID_TRANSPORT_CONTEXT':
      case 'PEER_DISCONNECTED':
        return failure('unavailable')
      default:
        return failure('invalid-request')
    }
  }
  if (error instanceof PasskeyRequestCoordinatorError) {
    switch (error.code) {
      case 'REQUEST_DENIED':
      case 'USER_VERIFICATION_FAILED':
      case 'REQUEST_ABORTED':
        return failure('cancelled')
      case 'REQUEST_UNAVAILABLE':
        // The ceremony found no passkey, or no login to add one to, for this RP ID.
        return failure('not-found')
      case 'INVALID_REQUEST':
        return failure('invalid-request')
      case 'REQUEST_EXPIRED':
      case 'REQUEST_INVALIDATED':
        return failure('unavailable')
    }
  }
  if (error instanceof VaultError) {
    switch (error.code) {
      case 'LOCKED':
        return failure('locked')
      case 'REPROMPT_REQUIRED':
        return failure('reprompt-required')
      case 'NOT_FOUND':
      case 'INVALID_INPUT':
        // performAutofill reports an item edited since discovery as INVALID_INPUT.
        return failure('not-found')
    }
  }
  return failure('unavailable')
}

/** Removes a leftover socket from a previous run. Anything that is not a socket is left alone. */
async function removeStaleSocket(path: string): Promise<void> {
  let stat: Awaited<ReturnType<typeof lstat>>
  try {
    stat = await lstat(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return
    throw error
  }
  if (!stat.isSocket()) throw new Error('CREDENTIAL_PROVIDER_SOCKET_PATH_UNSAFE')
  await unlink(path)
}

/**
 * The Unix socket the AutoFill appex talks to: one verified peer, one request, one response.
 * Secrets exist only inside `performAutofill`'s consumer and the single response frame.
 */
export class CredentialProviderServer {
  private state: 'stopped' | 'running' | 'disposed' = 'stopped'
  private lifecycle: Promise<void> = Promise.resolve()
  private server: Server | null = null
  private ownedSocket: { dev: number; ino: number } | null = null
  /** Answers each in-flight exchange immediately; later results from the vault are dropped. */
  private readonly pending = new Set<(response: CredentialProviderResponse) => void>()
  private readonly sockets = new Set<Socket>()
  /** The contract's server start epoch, shared by every connection this server accepts. */
  private readonly epoch = Date.now()

  constructor(private readonly options: CredentialProviderServerOptions) {}

  start(): Promise<void> {
    if (this.state !== 'stopped') return this.lifecycle
    this.state = 'running'
    const listening = this.lifecycle.then(() => this.listen())
    this.lifecycle = listening.catch(() => {
      if (this.state === 'running') this.state = 'stopped'
    })
    return listening
  }

  /** Lock barrier: every request still waiting on the vault is answered `locked`. */
  onVaultLocked(): void {
    for (const respond of [...this.pending]) respond(failure('locked'))
  }

  dispose(): Promise<void> {
    if (this.state === 'disposed') return this.lifecycle
    this.state = 'disposed'
    for (const respond of [...this.pending]) respond(failure('unavailable'))
    for (const socket of this.sockets) socket.destroy()
    this.lifecycle = this.lifecycle.then(() => this.close())
    return this.lifecycle
  }

  private async listen(): Promise<void> {
    const path = this.options.socketPath
    await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    await removeStaleSocket(path)
    if (this.state !== 'running') return
    const server = createServer({ allowHalfOpen: true }, (socket) => this.accept(socket))
    server.maxConnections = this.options.maxConnections ?? DEFAULT_MAX_CONNECTIONS
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(path, () => {
        server.off('error', reject)
        resolve()
      })
    })
    this.server = server
    server.on('error', () => console.error('[credential-provider] socket server error'))
    const stat = await lstat(path)
    this.ownedSocket = { dev: stat.dev, ino: stat.ino }
    await chmod(path, 0o600)
  }

  private async close(): Promise<void> {
    const server = this.server
    this.server = null
    if (!server) return
    const owned = this.ownedSocket
    this.ownedSocket = null
    // net.Server#close unlinks the path it bound only on some platforms; remove our own inode.
    try {
      const current = await lstat(this.options.socketPath)
      if (owned && current.dev === owned.dev && current.ino === owned.ino) {
        await unlink(this.options.socketPath)
      }
    } catch {
      // Already gone.
    }
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }

  private accept(socket: Socket): void {
    socket.on('error', () => socket.destroy())
    const fd = socketFd(socket)
    let verified = false
    try {
      verified = this.state === 'running' && fd !== null && this.options.verifyPeer(fd)
    } catch {
      verified = false
    }
    if (!verified) {
      socket.destroy()
      return
    }
    this.sockets.add(socket)

    // Aborted once the exchange is over, answered or not, so a passkey dialog never outlives it.
    const connection = new AbortController()
    let answered = false
    const respond = (response: CredentialProviderResponse): void => {
      if (answered) return
      answered = true
      clearTimeout(deadline)
      this.pending.delete(respond)
      connection.abort()
      socket.removeAllListeners('data')
      socket.removeAllListeners('end')
      if (socket.destroyed) return
      const frame =
        encodeCredentialProviderResponse(response) ??
        encodeCredentialProviderResponse(failure('unavailable'))!
      socket.end(frame, () => socket.destroy())
    }
    const armDeadline = (timeoutMs: number): NodeJS.Timeout =>
      setTimeout(() => respond(failure('unavailable')), timeoutMs)
    let deadline = armDeadline(this.options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS)
    socket.once('close', () => {
      answered = true
      clearTimeout(deadline)
      this.pending.delete(respond)
      connection.abort()
      this.sockets.delete(socket)
    })
    socket.once('end', () => respond(failure('invalid-request')))

    const decoder = new CredentialProviderFrameDecoder()
    socket.on('data', (chunk: Buffer) => {
      const decoded = decoder.push(chunk)
      if (decoded.kind === 'incomplete') return
      socket.removeAllListeners('data')
      socket.removeAllListeners('end')
      if (decoded.kind === 'invalid') {
        respond(failure('invalid-request'))
        return
      }
      const request = parseCredentialProviderRequest(decoded.payload)
      if (!request) {
        respond(failure('invalid-request'))
        return
      }
      if (isPasskeyPayload(request)) {
        clearTimeout(deadline)
        deadline = armDeadline(
          this.options.passkeyRequestTimeoutMs ?? PASSKEY_PROVIDER_REQUEST_TIMEOUT_MS
        )
        // The extension closes its end when the system or the user cancels the request.
        socket.once('end', () => {
          connection.abort()
          socket.destroy()
        })
      }
      this.pending.add(respond)
      void this.handle(request, connection.signal).then(respond, () =>
        respond(failure('unavailable'))
      )
    })
  }

  private async handle(
    request: CredentialProviderRequest,
    signal: AbortSignal
  ): Promise<CredentialProviderResponse> {
    try {
      switch (request.op) {
        case 'list':
        case 'one-time-code-list':
          return await this.list(request.targetUrls, request.op === 'one-time-code-list')
        case 'credential':
        case 'one-time-code':
          return await this.credential(request.itemId, request.targetUrls, request.op)
        case 'passkey-get':
        case 'passkey-create':
          return await this.passkey(request, signal)
      }
    } catch (error) {
      const response = errorResponse(error)
      // A fill for a chosen item runs without UI, so only list and passkey requests raise the window.
      const fillsChosenItem = request.op === 'credential' || request.op === 'one-time-code'
      if (!fillsChosenItem && !response.ok && response.error === 'locked') {
        this.options.focusMainWindowForUnlock()
      }
      return response
    }
  }

  private async passkey(
    request: PasskeyPayload,
    signal: AbortSignal
  ): Promise<CredentialProviderResponse> {
    const transport = {
      provider: AUTHENTICATION_SERVICES_PASSKEY_PROVIDER,
      binding: randomUUID(),
      epoch: this.epoch,
      signal
    }
    if (request.op === 'passkey-create') {
      const ceremony = bindAuthenticationServicesPasskeyRequest(request, transport)
      return passkeyRegistrationResponse(await this.options.passkeys.register(ceremony))
    }
    const ceremony = bindAuthenticationServicesPasskeyRequest(request, transport)
    return passkeyAssertionResponse(await this.options.passkeys.assert(ceremony))
  }

  /** A malformed URL only means this service matches nothing; other errors fail the request. */
  private async discover(targetUrl: string): Promise<AutofillDiscoveryResult | null> {
    try {
      return await this.options.vault.discoverAutofillCandidates(targetUrl)
    } catch (error) {
      if (isVaultErrorCode(error, 'INVALID_INPUT')) return null
      throw error
    }
  }

  private async list(
    targetUrls: readonly string[],
    oneTimeCodesOnly: boolean
  ): Promise<CredentialProviderResponse> {
    const items = new Map<string, CredentialProviderListItem>()
    for (const targetUrl of targetUrls) {
      const discovery = await this.discover(targetUrl)
      for (const candidate of discovery?.candidates ?? []) {
        if (items.size >= CREDENTIAL_PROVIDER_MAX_LIST_ITEMS) break
        if (items.has(candidate.id) || (oneTimeCodesOnly && !candidate.hasTotp)) continue
        items.set(candidate.id, {
          id: candidate.id,
          name: candidate.name,
          username: candidate.username,
          reprompt: candidate.reprompt === 1
        })
      }
    }
    return { ok: true, items: [...items.values()] }
  }

  private async credential(
    itemId: string,
    targetUrls: readonly string[],
    op: 'credential' | 'one-time-code'
  ): Promise<CredentialProviderResponse> {
    for (const targetUrl of targetUrls) {
      const discovery = await this.discover(targetUrl)
      const candidate = discovery?.candidates.find(({ id }) => id === itemId)
      if (!discovery || !candidate) continue
      if (op === 'one-time-code' && !candidate.hasTotp) return failure('not-found')
      const captured: { credentials?: AutofillCredentials } = {}
      await this.options.vault.performAutofill(
        {
          itemId,
          targetUrl: discovery.targetUrl,
          expectedGeneration: discovery.generation,
          expectedUpdatedAt: candidate.updatedAt
        },
        // The appex never collects a master password; protected items fail closed.
        () => false,
        async (credentials) => {
          captured.credentials = credentials
        }
      )
      if (!captured.credentials) return failure('unavailable')
      const { username, password, totp } = captured.credentials
      if (op === 'credential') return { ok: true, credential: { username, password } }
      return totp === null ? failure('unavailable') : { ok: true, oneTimeCode: { code: totp } }
    }
    return failure('not-found')
  }
}
