import { mkdtemp, rm, stat } from 'node:fs/promises'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type {
  AutofillCandidate,
  AutofillCredentialConsumer,
  AutofillDiscoveryResult,
  AutofillExecutionRequest
} from '../autofill'
import type {
  PasskeyAssertion,
  PasskeyCeremonyCreateRequest,
  PasskeyCeremonyGetRequest,
  PasskeyRegistration
} from '../passkey-ceremony-service'
import { PasskeyRequestCoordinatorError } from '../passkey-request-coordinator'
import { VaultError } from '../vault-errors'
import {
  CredentialProviderServer,
  type CredentialProviderPasskeys,
  type CredentialProviderVault
} from './server'

const ITEM_A = '0f8fad5b-d9cb-469f-a165-70867728950e'
const ITEM_B = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const PROTECTED = '16fd2706-8baf-433b-82eb-8c7fada847da'

const directories: string[] = []
const servers: CredentialProviderServer[] = []

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => server.dispose()))
  await Promise.all(directories.splice(0).map((dir) => rm(dir, { recursive: true, force: true })))
})

function candidate(id: string, overrides: Partial<AutofillCandidate> = {}): AutofillCandidate {
  return {
    id,
    name: `Item ${id.slice(0, 4)}`,
    username: `user-${id.slice(0, 4)}`,
    hostname: 'example.com',
    reprompt: 0,
    updatedAt: '2026-01-01T00:00:00.000Z',
    hasTotp: false,
    ...overrides
  }
}

function discovery(targetUrl: string, candidates: AutofillCandidate[]): AutofillDiscoveryResult {
  return { generation: 3, targetUrl, candidates }
}

type FakeVault = CredentialProviderVault & {
  discoverAutofillCandidates: ReturnType<typeof vi.fn>
  performAutofill: ReturnType<typeof vi.fn>
}

function fakeVault(): FakeVault {
  const byUrl: Record<string, AutofillCandidate[]> = {
    'https://example.com/': [
      candidate(ITEM_A),
      candidate(PROTECTED, { reprompt: 1, username: '' })
    ],
    'https://login.example.com/': [candidate(ITEM_B, { hasTotp: true }), candidate(ITEM_A)]
  }
  return {
    discoverAutofillCandidates: vi.fn(async (url: string) => {
      if (!url.startsWith('https://')) throw new VaultError('INVALID_INPUT')
      return discovery(url, byUrl[url] ?? [])
    }),
    performAutofill: vi.fn(
      async (
        request: AutofillExecutionRequest,
        validate: (ids: readonly string[], state: { generation: number }) => boolean,
        consume: AutofillCredentialConsumer
      ) => {
        if (request.itemId === PROTECTED && !validate([PROTECTED], { generation: 3 })) {
          throw new VaultError('REPROMPT_REQUIRED')
        }
        await consume({
          username: 'alice',
          password: `secret-for-${request.itemId}`,
          totp: request.itemId === ITEM_B ? '123456' : null
        })
      }
    )
  }
}

const ASSERTION: PasskeyAssertion = {
  type: 'public-key',
  credentialId: Uint8Array.from([1, 2, 3]),
  rawId: Uint8Array.from([1, 2, 3]),
  authenticatorData: Uint8Array.from([4]),
  signature: Uint8Array.from([5, 6]),
  userHandle: Uint8Array.from([7])
}

const REGISTRATION: PasskeyRegistration = {
  type: 'public-key',
  credentialId: Uint8Array.from([8]),
  rawId: Uint8Array.from([8]),
  attestationObject: Uint8Array.from([9, 10]),
  authenticatorData: Uint8Array.from([11]),
  publicKey: Uint8Array.from([12]),
  publicKeyAlgorithm: -7,
  alg: -7
}

type FakePasskeys = CredentialProviderPasskeys & {
  register: ReturnType<
    typeof vi.fn<(request: PasskeyCeremonyCreateRequest) => Promise<PasskeyRegistration>>
  >
  assert: ReturnType<
    typeof vi.fn<(request: PasskeyCeremonyGetRequest) => Promise<PasskeyAssertion>>
  >
}

function fakePasskeys(): FakePasskeys {
  return {
    register: vi.fn(async () => REGISTRATION),
    assert: vi.fn(async () => ASSERTION)
  }
}

/** Resolves like a ceremony that is still showing its dialog: only when the request aborts. */
function untilAborted(request: { signal: AbortSignal }): Promise<never> {
  return new Promise((_resolve, reject) => {
    request.signal.addEventListener('abort', () =>
      reject(new PasskeyRequestCoordinatorError('REQUEST_ABORTED'))
    )
  })
}

async function startServer(
  vault: CredentialProviderVault,
  overrides: {
    verifyPeer?: (fd: number) => boolean
    requestTimeoutMs?: number
    passkeyRequestTimeoutMs?: number
    passkeys?: CredentialProviderPasskeys
  } = {}
): Promise<{
  server: CredentialProviderServer
  socketPath: string
  focus: ReturnType<typeof vi.fn>
}> {
  const directory = await mkdtemp(join(tmpdir(), 'bw-cp-'))
  directories.push(directory)
  const socketPath = join(directory, 'group', 'p.sock')
  const focus = vi.fn()
  const server = new CredentialProviderServer({
    socketPath,
    vault,
    passkeys: overrides.passkeys ?? fakePasskeys(),
    verifyPeer: overrides.verifyPeer ?? (() => true),
    focusMainWindowForUnlock: focus,
    ...(overrides.requestTimeoutMs ? { requestTimeoutMs: overrides.requestTimeoutMs } : {}),
    ...(overrides.passkeyRequestTimeoutMs
      ? { passkeyRequestTimeoutMs: overrides.passkeyRequestTimeoutMs }
      : {})
  })
  servers.push(server)
  await server.start()
  return { server, socketPath, focus }
}

function frame(value: unknown): Buffer {
  const body = Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
  const header = Buffer.alloc(4)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

/** Sends raw bytes and resolves with the decoded response, or `null` if the server hung up. */
function exchange(socketPath: string, bytes: Buffer, halfClose = false): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath)
    const chunks: Buffer[] = []
    socket.on('connect', () => {
      socket.write(bytes)
      if (halfClose) socket.end()
    })
    socket.on('data', (chunk) => chunks.push(chunk))
    socket.on('error', (error: NodeJS.ErrnoException) =>
      error.code === 'ECONNRESET' || error.code === 'EPIPE' ? undefined : reject(error)
    )
    socket.on('close', () => {
      const all = Buffer.concat(chunks)
      if (all.length === 0) return resolve(null)
      expect(all.readUInt32BE(0)).toBe(all.length - 4)
      resolve(JSON.parse(all.subarray(4).toString('utf8')))
    })
  })
}

const services = (...urls: string[]): { type: 'url'; identifier: string }[] =>
  urls.map((identifier) => ({ type: 'url', identifier }))

describe('CredentialProviderServer', () => {
  it('creates a private directory and an owner-only socket', async () => {
    const { socketPath } = await startServer(fakeVault())
    expect((await stat(join(socketPath, '..'))).mode & 0o777).toBe(0o700)
    expect((await stat(socketPath)).mode & 0o777).toBe(0o600)
  })

  it('closes an unverified peer without reading or answering', async () => {
    const vault = fakeVault()
    const verifyPeer = vi.fn(() => false)
    const { socketPath } = await startServer(vault, { verifyPeer })
    const request = frame({ v: 1, op: 'list', services: services('https://example.com/') })
    expect(await exchange(socketPath, request)).toBeNull()
    expect(verifyPeer).toHaveBeenCalledWith(expect.any(Number))
    expect(vault.discoverAutofillCandidates).not.toHaveBeenCalled()
  })

  it('lists the union of every service once per item, with protected items flagged', async () => {
    const { socketPath } = await startServer(fakeVault())
    const response = await exchange(
      socketPath,
      frame({
        v: 1,
        op: 'list',
        services: [
          { type: 'domain', identifier: 'example.com' },
          { type: 'url', identifier: 'https://login.example.com/' },
          { type: 'url', identifier: 'ftp://example.com/' }
        ]
      })
    )
    expect(response).toEqual({
      v: 1,
      ok: true,
      items: [
        { id: ITEM_A, name: 'Item 0f8f', username: 'user-0f8f', reprompt: false },
        { id: PROTECTED, name: 'Item 16fd', username: '', reprompt: true },
        { id: ITEM_B, name: 'Item 7c9e', username: 'user-7c9e', reprompt: false }
      ]
    })
  })

  it('caps the list at 50 items', async () => {
    const vault = fakeVault()
    const many = Array.from({ length: 60 }, (_, index) =>
      candidate(`0f8fad5b-d9cb-469f-a165-${index.toString().padStart(12, '0')}`)
    )
    vault.discoverAutofillCandidates.mockImplementation(async (url: string) => discovery(url, many))
    const { socketPath } = await startServer(vault)
    const response = (await exchange(
      socketPath,
      frame({ v: 1, op: 'list', services: services('https://example.com/') })
    )) as { items: unknown[] }
    expect(response.items).toHaveLength(50)
  })

  it('answers locked and brings the main window forward when the vault is locked', async () => {
    const vault = fakeVault()
    vault.discoverAutofillCandidates.mockRejectedValue(new VaultError('LOCKED'))
    const { socketPath, focus } = await startServer(vault)
    expect(
      await exchange(
        socketPath,
        frame({ v: 1, op: 'list', services: services('https://example.com/') })
      )
    ).toEqual({ v: 1, ok: false, error: 'locked' })
    expect(focus).toHaveBeenCalledOnce()
  })

  it('returns the credential from the discovery that contains the item', async () => {
    const vault = fakeVault()
    const { socketPath } = await startServer(vault)
    const response = await exchange(
      socketPath,
      frame({
        v: 1,
        op: 'credential',
        itemId: ITEM_B,
        services: services('https://example.com/', 'https://login.example.com/')
      }),
      true
    )
    expect(response).toEqual({
      v: 1,
      ok: true,
      credential: { username: 'alice', password: `secret-for-${ITEM_B}` }
    })
    expect(vault.performAutofill).toHaveBeenCalledWith(
      {
        itemId: ITEM_B,
        targetUrl: 'https://login.example.com/',
        expectedGeneration: 3,
        expectedUpdatedAt: '2026-01-01T00:00:00.000Z'
      },
      expect.any(Function),
      expect.any(Function)
    )
  })

  it('maps protected, missing and failing items to stable error codes', async () => {
    const vault = fakeVault()
    const { socketPath } = await startServer(vault)
    const ask = (itemId: string): Promise<unknown> =>
      exchange(
        socketPath,
        frame({ v: 1, op: 'credential', itemId, services: services('https://example.com/') })
      )
    expect(await ask(PROTECTED)).toEqual({ v: 1, ok: false, error: 'reprompt-required' })
    expect(await ask(ITEM_B)).toEqual({ v: 1, ok: false, error: 'not-found' })
    vault.performAutofill.mockRejectedValueOnce(new Error('disk exploded at /Users/secret'))
    expect(await ask(ITEM_A)).toEqual({ v: 1, ok: false, error: 'unavailable' })
  })

  it('lists only items with a TOTP secret for one-time code requests', async () => {
    const { socketPath } = await startServer(fakeVault())
    expect(
      await exchange(
        socketPath,
        frame({
          v: 1,
          op: 'one-time-code-list',
          services: services('https://example.com/', 'https://login.example.com/')
        })
      )
    ).toEqual({
      v: 1,
      ok: true,
      items: [{ id: ITEM_B, name: 'Item 7c9e', username: 'user-7c9e', reprompt: false }]
    })
  })

  it('answers the current code, or not-found for an item without TOTP', async () => {
    const vault = fakeVault()
    const { socketPath } = await startServer(vault)
    const request = (itemId: string): Buffer =>
      frame({
        v: 1,
        op: 'one-time-code',
        itemId,
        services: services('https://login.example.com/')
      })
    expect(await exchange(socketPath, request(ITEM_B))).toEqual({
      v: 1,
      ok: true,
      oneTimeCode: { code: '123456' }
    })
    expect(await exchange(socketPath, request(ITEM_A))).toEqual({
      v: 1,
      ok: false,
      error: 'not-found'
    })
    expect(vault.performAutofill).toHaveBeenCalledTimes(1)
  })

  it('answers unavailable when a TOTP secret cannot produce a code', async () => {
    const vault = fakeVault()
    vault.performAutofill.mockImplementation(
      async (_request: unknown, _validate: unknown, consume: AutofillCredentialConsumer) => {
        await consume({ username: 'alice', password: 'secret', totp: null })
      }
    )
    const { socketPath } = await startServer(vault)
    expect(
      await exchange(
        socketPath,
        frame({
          v: 1,
          op: 'one-time-code',
          itemId: ITEM_B,
          services: services('https://login.example.com/')
        })
      )
    ).toEqual({ v: 1, ok: false, error: 'unavailable' })
  })

  it('answers invalid-request for malformed frames and payloads', async () => {
    const { socketPath } = await startServer(fakeVault())
    const invalid = { v: 1, ok: false, error: 'invalid-request' }
    expect(await exchange(socketPath, frame('{not json'))).toEqual(invalid)
    expect(await exchange(socketPath, frame({ v: 1, op: 'nope', services: [] }))).toEqual(invalid)
    const oversized = Buffer.alloc(4)
    oversized.writeUInt32BE(16 * 1024 + 1, 0)
    expect(await exchange(socketPath, oversized)).toEqual(invalid)
    expect(await exchange(socketPath, Buffer.from([0, 0]), true)).toEqual(invalid)
  })

  it('answers locked when the vault locks mid-request and never sends the late credential', async () => {
    const vault = fakeVault()
    let release!: () => void
    const released = new Promise<void>((resolve) => (release = resolve))
    vault.performAutofill.mockImplementation(
      async (
        _request: AutofillExecutionRequest,
        _validate: unknown,
        consume: AutofillCredentialConsumer
      ) => {
        await released
        await consume({ username: 'alice', password: 'late-secret', totp: null })
      }
    )
    const { server, socketPath } = await startServer(vault)
    const pending = exchange(
      socketPath,
      frame({ v: 1, op: 'credential', itemId: ITEM_A, services: services('https://example.com/') })
    )
    await vi.waitFor(() => expect(vault.performAutofill).toHaveBeenCalled())
    server.onVaultLocked()
    expect(await pending).toEqual({ v: 1, ok: false, error: 'locked' })
    release()
  })

  it('times out a silent client with unavailable', async () => {
    const { socketPath } = await startServer(fakeVault(), { requestTimeoutMs: 50 })
    expect(await exchange(socketPath, Buffer.alloc(0))).toEqual({
      v: 1,
      ok: false,
      error: 'unavailable'
    })
  })

  it('starts and disposes idempotently and removes its socket', async () => {
    const { server, socketPath } = await startServer(fakeVault())
    await server.start()
    await Promise.all([server.dispose(), server.dispose()])
    await expect(stat(socketPath)).rejects.toMatchObject({ code: 'ENOENT' })
    await server.start()
    await expect(stat(socketPath)).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('replaces a stale socket left by a previous run', async () => {
    const first = await startServer(fakeVault())
    const second = new CredentialProviderServer({
      socketPath: first.socketPath,
      vault: fakeVault(),
      passkeys: fakePasskeys(),
      verifyPeer: () => true,
      focusMainWindowForUnlock: () => undefined
    })
    servers.push(second)
    await second.start()
    expect(
      await exchange(
        first.socketPath,
        frame({ v: 1, op: 'list', services: services('https://example.com/') })
      )
    ).toMatchObject({ ok: true })
  })
})

describe('CredentialProviderServer passkeys', () => {
  const b64 = (bytes: number[] | Buffer): string => Buffer.from(bytes).toString('base64url')
  const hash = b64(Buffer.alloc(32, 1))
  const passkeyGet = (overrides: Record<string, unknown> = {}): Buffer =>
    frame({
      v: 1,
      op: 'passkey-get',
      rpId: 'example.com',
      clientDataHash: hash,
      allowCredentialIds: [],
      userVerification: 'preferred',
      ...overrides
    })
  const passkeyCreate = (overrides: Record<string, unknown> = {}): Buffer =>
    frame({
      v: 1,
      op: 'passkey-create',
      rpId: 'example.com',
      clientDataHash: hash,
      userName: 'alice',
      userHandle: b64([7]),
      excludeCredentialIds: [],
      algorithms: [-7],
      userVerification: 'required',
      ...overrides
    })

  it('answers an assertion bound to the connection and the system hash', async () => {
    const passkeys = fakePasskeys()
    const { socketPath } = await startServer(fakeVault(), { passkeys })
    expect(await exchange(socketPath, passkeyGet())).toEqual({
      v: 1,
      ok: true,
      passkeyAssertion: {
        credentialId: 'AQID',
        userHandle: 'Bw',
        authenticatorData: 'BA',
        signature: 'BQY'
      }
    })
    const request = passkeys.assert.mock.calls[0]![0]
    expect(request).toMatchObject({
      kind: 'get',
      peer: { provider: 'macos-authentication-services' },
      origin: 'https://example.com',
      clientDataHash: [...Buffer.alloc(32, 1)],
      challenge: [...Buffer.alloc(32, 1)]
    })
    expect(request.signal.aborted).toBe(true)
  })

  it('answers a registration and gives each connection its own peer binding', async () => {
    const passkeys = fakePasskeys()
    const { socketPath } = await startServer(fakeVault(), { passkeys })
    expect(await exchange(socketPath, passkeyCreate())).toEqual({
      v: 1,
      ok: true,
      passkeyRegistration: { credentialId: 'CA', attestationObject: 'CQo' }
    })
    await exchange(socketPath, passkeyCreate())
    const [first, second] = passkeys.register.mock.calls.map(([request]) => request.peer)
    expect(first!.binding).not.toBe(second!.binding)
    expect(first!.epoch).toBe(second!.epoch)
  })

  it('maps binding and ceremony failures to the v2 error codes', async () => {
    const passkeys = fakePasskeys()
    const vault = fakeVault()
    const { socketPath, focus } = await startServer(vault, { passkeys })
    const error = async (request: Buffer): Promise<unknown> =>
      ((await exchange(socketPath, request)) as { error?: unknown }).error

    expect(await error(passkeyCreate({ algorithms: [-257] }))).toBe('unsupported')
    expect(await error(passkeyGet({ rpId: 'EXAMPLE.com' }))).toBe('invalid-request')
    expect(passkeys.register).not.toHaveBeenCalled()
    expect(passkeys.assert).not.toHaveBeenCalled()

    const cases: [unknown, string][] = [
      [new PasskeyRequestCoordinatorError('REQUEST_DENIED'), 'cancelled'],
      [new PasskeyRequestCoordinatorError('USER_VERIFICATION_FAILED'), 'cancelled'],
      [new PasskeyRequestCoordinatorError('REQUEST_UNAVAILABLE'), 'not-found'],
      [new PasskeyRequestCoordinatorError('REQUEST_EXPIRED'), 'unavailable'],
      [new VaultError('NOT_FOUND'), 'not-found'],
      [new Error('disk exploded at /Users/secret'), 'unavailable'],
      [new VaultError('LOCKED'), 'locked']
    ]
    for (const [thrown, code] of cases) {
      passkeys.assert.mockRejectedValueOnce(thrown)
      expect(await error(passkeyGet())).toBe(code)
    }
    expect(focus).toHaveBeenCalledOnce()
  })

  it('aborts the ceremony when the extension closes the connection first', async () => {
    const passkeys = fakePasskeys()
    passkeys.assert.mockImplementation(untilAborted)
    const { socketPath } = await startServer(fakeVault(), { passkeys })
    const socket = createConnection(socketPath)
    socket.on('error', () => undefined)
    socket.on('connect', () => socket.write(passkeyGet()))
    await vi.waitFor(() => expect(passkeys.assert).toHaveBeenCalled())
    const { signal } = passkeys.assert.mock.calls[0]![0]
    expect(signal.aborted).toBe(false)
    socket.destroy()
    await vi.waitFor(() => expect(signal.aborted).toBe(true))
  })

  it('answers locked and closes the dialog at the lock barrier', async () => {
    const passkeys = fakePasskeys()
    passkeys.register.mockImplementation(untilAborted)
    const { server, socketPath } = await startServer(fakeVault(), { passkeys })
    const pending = exchange(socketPath, passkeyCreate())
    await vi.waitFor(() => expect(passkeys.register).toHaveBeenCalled())
    server.onVaultLocked()
    expect(await pending).toEqual({ v: 1, ok: false, error: 'locked' })
    expect(passkeys.register.mock.calls[0]![0].signal.aborted).toBe(true)
  })

  it('gives passkeys their own deadline, longer than the password one', async () => {
    const passkeys = fakePasskeys()
    passkeys.assert.mockImplementation(untilAborted)
    const vault = fakeVault()
    vault.discoverAutofillCandidates.mockImplementation(() => new Promise(() => undefined))
    const { socketPath } = await startServer(vault, {
      passkeys,
      requestTimeoutMs: 40,
      passkeyRequestTimeoutMs: 400
    })
    const timed = async (request: Buffer): Promise<{ response: unknown; elapsed: number }> => {
      const started = performance.now()
      const response = await exchange(socketPath, request)
      return { response, elapsed: performance.now() - started }
    }
    const [password, passkey] = await Promise.all([
      timed(frame({ v: 1, op: 'list', services: services('https://example.com/') })),
      timed(passkeyGet())
    ])
    const unavailable = { v: 1, ok: false, error: 'unavailable' }
    expect(password.response).toEqual(unavailable)
    expect(password.elapsed).toBeLessThan(300)
    expect(passkey.response).toEqual(unavailable)
    expect(passkey.elapsed).toBeGreaterThanOrEqual(390)
    expect(passkeys.assert.mock.calls[0]![0].signal.aborted).toBe(true)
  })
})
