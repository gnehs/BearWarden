import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AutofillCredentials } from './autofill'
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

describe('VaultService credential provider identities', () => {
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

    const snapshot = await service.listCredentialProviderIdentities()

    expect(snapshot.generation).toBe(await service.unlockedGeneration())
    const base = { kind: 'password', user: 'alice', recordIdentifier: login.id, rank: 0 }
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

    const { identities } = await service.listCredentialProviderIdentities()

    expect(identities).toEqual([
      {
        kind: 'password',
        type: 'domain',
        identifier: 'example.com',
        user: 'u',
        recordIdentifier: used.id,
        rank: 1
      }
    ])
  })

  it('publishes discoverable passkeys of usable items with base64url ids', async () => {
    const service = await createHarness()
    const addPasskey = async (
      name: string,
      options: { discoverable?: boolean; reprompt?: 0 | 1; userName?: string } = {}
    ): Promise<{ id: string; credentialId: Uint8Array }> => {
      const login = await service.createLogin({
        name,
        username: `${name}-login`,
        ...(options.reprompt === undefined ? {} : { reprompt: options.reprompt })
      })
      const created = await service.createPasskey(
        {
          itemId: login.id,
          expectedUpdatedAt: login.updatedAt,
          expectedGeneration: await service.unlockedGeneration(),
          rpId: 'example.com',
          rpName: 'Example',
          userHandle: Buffer.from(`handle-${name}`),
          userName: options.userName ?? `${name}-passkey`,
          userDisplayName: name,
          discoverable: options.discoverable ?? true,
          replaceExisting: false,
          requireUserVerification: false,
          userVerified: false
        },
        () => true
      )
      return { id: login.id, credentialId: created.credentialId }
    }
    const usable = await addPasskey('usable')
    await addPasskey('server-side', { discoverable: false })
    await addPasskey('protected', { reprompt: 1 })

    const { identities } = await service.listCredentialProviderIdentities()

    expect(identities).toEqual([
      {
        kind: 'passkey',
        rpId: 'example.com',
        userName: 'usable-passkey',
        credentialId: Buffer.from(usable.credentialId).toString('base64url'),
        userHandle: Buffer.from('handle-usable').toString('base64url'),
        recordIdentifier: usable.id,
        rank: 0
      }
    ])
  })

  it('publishes a one-time code identity beside each password one and fills the current code', async () => {
    const service = await createHarness()
    const login = await service.createLogin({
      name: 'With TOTP',
      username: '',
      password: 'pw',
      totp: 'JBSWY3DPEHPK3PXP',
      uris: [{ uri: 'https://example.com/', match: null }]
    })
    const broken = await service.createLogin({
      name: 'Broken TOTP',
      username: 'b',
      totp: 'not base32!',
      uris: [{ uri: 'https://example.com/', match: null }]
    })

    const { identities } = await service.listCredentialProviderIdentities()
    const identity = { type: 'domain', identifier: 'example.com', rank: 0 }
    expect(identities).toEqual([
      { kind: 'password', ...identity, user: '', recordIdentifier: login.id },
      { kind: 'one-time-code', ...identity, label: 'With TOTP', recordIdentifier: login.id },
      { kind: 'password', ...identity, user: 'b', recordIdentifier: broken.id },
      { kind: 'one-time-code', ...identity, label: 'b', recordIdentifier: broken.id }
    ])
    expect(JSON.stringify(identities)).not.toContain('JBSWY3DPEHPK3PXP')

    const discovery = await service.discoverAutofillCandidates('https://example.com/')
    expect(discovery.candidates.map(({ id, hasTotp }) => ({ id, hasTotp }))).toEqual(
      expect.arrayContaining([
        { id: login.id, hasTotp: true },
        { id: broken.id, hasTotp: true }
      ])
    )
    const fill = async (item: { id: string; updatedAt: string }): Promise<unknown> => {
      let filled: AutofillCredentials | undefined
      await service.performAutofill(
        {
          itemId: item.id,
          targetUrl: discovery.targetUrl,
          expectedGeneration: discovery.generation,
          expectedUpdatedAt: item.updatedAt
        },
        () => false,
        async (credentials) => {
          filled = credentials
        }
      )
      return filled
    }
    expect(await fill(login)).toEqual({
      username: '',
      password: 'pw',
      totp: expect.stringMatching(/^\d{6}$/)
    })
    expect(await fill(broken)).toMatchObject({ totp: null })
  })

  it('fails closed while locked', async () => {
    const service = await createHarness()
    await service.lock()
    await expect(service.listCredentialProviderIdentities()).rejects.toMatchObject({
      code: 'LOCKED'
    })
  })
})
