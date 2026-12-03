// Packages the macOS app with the AutoFill credential provider. The ad-hoc build path in
// electron-builder.yml stays untouched; this script layers the signed-only pieces on top of it.
/* eslint-disable @typescript-eslint/explicit-function-return-type -- Native ESM keeps this packaging script runnable without a TypeScript executor. */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { build } from 'electron-builder'

const applicationIdentifier = 'B9L8C6DP9L.net.gnehs.bearwarden'
const projectRoot = resolve(import.meta.dirname, '..')
const appexPath = join(projectRoot, 'resources/bin/BearWardenCredentialProvider.appex')
const addonPath = join(projectRoot, 'resources/bin/credential-provider.node')

function fail(message) {
  console.error(message)
  process.exit(1)
}

function run(command, args, input) {
  return execFileSync(command, args, { encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'pipe'] })
}

function certificateHash(der) {
  return createHash('sha1').update(der).digest('hex').toUpperCase()
}

function appexSigningCertificateHash() {
  const directory = mkdtempSync(join(tmpdir(), 'bearwarden-appex-cert-'))
  try {
    run('codesign', ['-d', `--extract-certificates=${join(directory, 'cert')}`, appexPath])
    return certificateHash(readFileSync(join(directory, 'cert0')))
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

function readProfile(path) {
  const plist = run('security', ['cms', '-D', '-i', path])
  const extract = (keyPath, format = 'raw') => {
    try {
      return run('plutil', ['-extract', keyPath, format, '-o', '-', '-'], plist).trim()
    } catch {
      return undefined
    }
  }
  const certificateCount = Number(extract('DeveloperCertificates') ?? 0)
  return {
    path,
    applicationIdentifier: extract('Entitlements.com\\.apple\\.application-identifier'),
    expiresAt: new Date(extract('ExpirationDate') ?? 0),
    certificateHashes: Array.from({ length: certificateCount }, (_, index) =>
      certificateHash(Buffer.from(extract(`DeveloperCertificates.${index}`) ?? '', 'base64'))
    )
  }
}

function findProvisioningProfile(signingHash) {
  if (process.env.BEARWARDEN_MAC_PROVISIONING_PROFILE) {
    return resolve(process.env.BEARWARDEN_MAC_PROVISIONING_PROFILE)
  }
  const directory = join(homedir(), 'Library/Developer/Xcode/UserData/Provisioning Profiles')
  const candidates = existsSync(directory)
    ? readdirSync(directory)
        .filter((name) => name.endsWith('.provisionprofile'))
        .map((name) => readProfile(join(directory, name)))
        .filter(
          (profile) =>
            profile.applicationIdentifier === applicationIdentifier &&
            profile.expiresAt > new Date() &&
            profile.certificateHashes.includes(signingHash)
        )
        .sort((left, right) => right.expiresAt - left.expiresAt)
    : []
  if (candidates.length === 0) {
    fail(
      `No provisioning profile for ${applicationIdentifier} that includes the signing certificate was found. ` +
        'Set BEARWARDEN_MAC_PROVISIONING_PROFILE to its path.'
    )
  }
  return candidates[0].path
}

if (process.platform !== 'darwin') fail('The credential provider can only be packaged on macOS.')
if (!existsSync(appexPath) || !existsSync(addonPath)) {
  fail(
    'The credential provider is not built. Run BEARWARDEN_DEVELOPMENT_TEAM=<team> pnpm run build:native:mac:provider first.'
  )
}

// The outer app must be signed by the same certificate as the appex Xcode produced.
const identity = appexSigningCertificateHash()
const provisioningProfile = findProvisioningProfile(identity)
const args = new Set(process.argv.slice(2))

await build({
  mac: [],
  dir: args.has('--dir'),
  arm64: args.has('--arm64'),
  x64: args.has('--x64'),
  universal: args.has('--universal'),
  publish: 'never',
  config: {
    mac: {
      identity,
      provisioningProfile,
      // Restricted entitlements belong to the main executable only: the embedded profile is
      // checked against each signed process, and Electron helpers would be killed by AMFI.
      entitlements: 'build/entitlements.mac.provider.plist',
      entitlementsInherit: 'build/entitlements.mac.plist',
      preAutoEntitlements: false,
      extraFiles: [
        {
          from: 'resources/bin/BearWardenCredentialProvider.appex',
          to: 'PlugIns/BearWardenCredentialProvider.appex'
        }
      ],
      extraResources: [
        { from: 'resources/bin/credential-provider.node', to: 'credential-provider.node' }
      ]
    }
  }
})
