import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { EncryptedVaultStore } from './encrypted-vault-store'
import { VaultService } from './vault-service'

const MASTER_PASSWORD = 'correct horse battery staple'
const temporaryDirectories: string[] = []

async function createHarness(): Promise<VaultService> {
  const directory = await mkdtemp(join(tmpdir(), 'bearwarden-provider-vault-test-'))
  temporaryDirectories.push(directory)
  const service = new VaultService(new EncryptedVaultStore(join(directory, 'vault.json')), {
    copyText: vi.fn(),
    openExternal: vi.fn()
  })
  await service.setup(MASTER_PASSWORD)
  return service
}

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true }))
  )
})

describe('VaultService password provider identities', () => {
  it('publishes one metadata record per usable web URI and never a password', async () => {
    const service = await createHarness()
    const login = await service.createLogin({
      name: 'Example',
      username: 'alice',
      password: 'never-publish-this',
      uris: [
        { uri: 'https://www.example.com/login', match: null },
        { uri: 'https://www.example.com/other', match: 0 },
        { uri: 'http://host.example.com:8080/', match: 1 },
        { uri: 'https://example.com/start', match: 2 },
        { uri: 'https://example.com/exact', match: 3 },
        { uri: '^https://.*\\.example\\.com', match: 4 },
        { uri: 'https://never.example.com/', match: 5 },
        { uri: 'ssh://example.com', match: 0 },
        { uri: 'example.org', match: 0 },
        { uri: 'localhost', match: 0 }
      ]
    })

    const snapshot = await service.listPasswordProviderIdentities()

    expect(snapshot.generation).toBe(await service.unlockedGeneration())
    const base = { user: 'alice', recordIdentifier: login.id, rank: 0 }
    expect(snapshot.identities).toEqual([
      { type: 'domain', identifier: 'www.example.com', ...base },
      { type: 'domain', identifier: 'host.example.com', ...base },
      { type: 'url', identifier: 'https://example.com/start', ...base },
      { type: 'url', identifier: 'https://example.com/exact', ...base },
      { type: 'domain', identifier: 'example.org', ...base }
    ])
    expect(JSON.stringify(snapshot)).not.toContain('never-publish-this')
  })

  it('leaves out protected, archived and deleted items and ranks by usage', async () => {
    const service = await createHarness()
    const uris = [{ uri: 'https://example.com/', match: null }]
    await service.createLogin({ name: 'Protected', username: 'p', reprompt: 1, uris })
    const archived = await service.createLogin({ name: 'Archived', username: 'a', uris })
    await service.archiveLogin({ id: archived.id })
    const deleted = await service.createLogin({ name: 'Deleted', username: 'd', uris })
    await service.deleteLogin({ id: deleted.id })
    const used = await service.createLogin({
      name: 'Used',
      username: 'u',
      password: 'pw',
      uris
    })
    const discovery = await service.discoverAutofillCandidates('https://example.com/')
    await service.performAutofill(
      {
        itemId: used.id,
        targetUrl: discovery.targetUrl,
        expectedGeneration: discovery.generation,
        expectedUpdatedAt: used.updatedAt
      },
      () => false,
      async () => undefined
    )

    const { identities } = await service.listPasswordProviderIdentities()

    expect(identities).toEqual([
      { type: 'domain', identifier: 'example.com', user: 'u', recordIdentifier: used.id, rank: 1 }
    ])
  })

  it('fails closed while locked', async () => {
    const service = await createHarness()
    await service.lock()
    await expect(service.listPasswordProviderIdentities()).rejects.toMatchObject({ code: 'LOCKED' })
  })
})
