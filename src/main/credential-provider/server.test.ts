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
import { VaultError } from '../vault-errors'
import { CredentialProviderServer, type CredentialProviderVault } from './server'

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
    'https://login.example.com/': [candidate(ITEM_B), candidate(ITEM_A)]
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
        await consume({ username: 'alice', password: `secret-for-${request.itemId}` })
      }
    )
  }
}

async function startServer(
  vault: CredentialProviderVault,
  overrides: { verifyPeer?: (fd: number) => boolean; requestTimeoutMs?: number } = {}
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
    verifyPeer: overrides.verifyPeer ?? (() => true),
    focusMainWindowForUnlock: focus,
    ...(overrides.requestTimeoutMs ? { requestTimeoutMs: overrides.requestTimeoutMs } : {})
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
        await consume({ username: 'alice', password: 'late-secret' })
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
