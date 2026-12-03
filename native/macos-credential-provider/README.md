# BearWarden macOS credential provider

The AutoFill password, verification code and passkey provider has two native parts. Both implement the contract in
`docs/macos-credential-provider.md`.

- `Provider/` is the sandboxed app extension (`net.gnehs.bearwarden.credential-provider`). It
  asks the running BearWarden main process for logins over the App Group socket and shows a
  programmatic AppKit picker. Passkey requests are forwarded to BearWarden, which approves and
  signs them in its main window while the extension waits. Closing the extension closes the
  socket, which aborts the ceremony. Strings live in `en.lproj` and `zh-Hant.lproj`.
- `addon/credential_provider.m` is the Node-API addon (`credential-provider.node`) that the
  Electron main process loads. `ASCredentialIdentityStore` only accepts calls from the
  extension's host app main executable, so the identity store lives here, together with
  `verifyPeer` for the socket. `replaceIdentities` takes password, one-time code and passkey
  identities and rejects the whole call with `internal` if any entry is malformed. One-time code
  identities need macOS 15 and are skipped on macOS 14.

## Build

```sh
BEARWARDEN_DEVELOPMENT_TEAM=B9L8C6DP9L pnpm run build:native:mac:provider
BEARWARDEN_DEVELOPMENT_TEAM=B9L8C6DP9L pnpm run build:unpack:provider
```

The first command generates the Xcode project with XcodeGen (not committed), builds the extension
with automatic signing (`-allowProvisioningUpdates`), builds the universal addon, signs the addon
with the extension's certificate, and writes both to `resources/bin/`. Without
`BEARWARDEN_DEVELOPMENT_TEAM` it prints a skip message and exits 0.

`scripts/package-macos-provider.mjs` packages the app on top of `electron-builder.yml`. It signs
the outer app with the extension's certificate, embeds the newest matching
`net.gnehs.bearwarden` provisioning profile from Xcode's profile directory (override with
`BEARWARDEN_MAC_PROVISIONING_PROFILE`), gives only the main executable
`build/entitlements.mac.provider.plist`, and leaves Electron helpers on the inherit entitlements.
The extension keeps its Xcode signature because electron-builder never re-signs `Contents/PlugIns`.

The CI release path does not use any of this and stays ad-hoc signed.
