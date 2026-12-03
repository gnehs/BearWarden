# macOS Password／Passkey Provider 方案

## 決策

BearWarden 在 macOS 14+ 應以 AuthenticationServices 的 **AutoFill Credential Provider
Extension** 提供系統密碼與 Passkey；`Ctrl+\\` Accessibility 自動填入則保留給 Chrome／Firefox
等未保證採用系統密碼 AutoFill 的場景。Passkey 不得透過 Accessibility 模擬，必須維持
WebAuthn 的 RP ID、origin、challenge 與 user verification 安全邊界。

Vaultwarden 不需要新增 provider API。網站 Passkey 仍是 Bitwarden cipher 內的端對端加密資料，
伺服器只負責同步；Vaultwarden 的 WebAuthn two-factor 是另一個功能。

## 平台能力與最低版本

- Host app 與 extension 都需要
  `com.apple.developer.authentication-services.autofill-credential-provider` entitlement。
- Extension point 是 `com.apple.authentication-services-credential-provider-ui`，controller 繼承
  `ASCredentialProviderViewController`。
- `Info.plist` 的 `ASCredentialProviderExtensionCapabilities` 啟用 `ProvidesPasswords`、
  `ProvidesPasskeys` 與 `ProvidesOneTimeCodes`。
- 密碼 provider 可從 macOS 11 起使用；第三方 Passkey identity、registration 與 assertion API
  需要 macOS 14，因此 BearWarden Passkey Provider 的 deployment target 設為 macOS 14。驗證碼
  identity 與 request 需要 macOS 15，在 macOS 14 上不提供。
- 使用者必須在系統設定主動啟用 BearWarden；app 不得自行靜默設為 provider。

官方參考：

- [AutoFill Credential Provider entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider)
- [ASCredentialProviderViewController](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller)
- [ASPasskeyCredentialIdentity](https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialidentity)
- [ASPasskeyRegistrationCredential](https://developer.apple.com/documentation/authenticationservices/aspasskeyregistrationcredential)
- [ASPasskeyAssertionCredential](https://developer.apple.com/documentation/authenticationservices/aspasskeyassertioncredential)
- [WWDC24：What’s new in Authentication Services](https://developer.apple.com/videos/play/wwdc2024/10125/)

## 建議架構

```mermaid
flowchart LR
  Website["網站 WebAuthn"] --> OS["macOS AuthenticationServices"]
  OS --> Appext["BearWarden Credential Provider appex"]
  Appext --> IPC["已簽署、request-bound IPC"]
  IPC --> Ingress["AuthenticationServices 專用可信 ingress"]
  Ingress --> Ceremony["共用選擇／UV／vault operation core"]
  Ceremony --> Vault["既有 VaultService／加密 cipher"]
  Vault --> Identity["ASCredentialIdentityStore metadata index"]
```

Extension 只做平台 adapter：

1. 接收 `ASPasskeyCredentialRequest` 或 password request。
2. 將系統提供的 RP ID、`clientDataHash`、credential descriptor、user verification requirement
   與 request lifetime 封裝成 bounded binary message。AuthenticationServices 不提供可由 hash
   還原的 `clientDataJSON`，extension 也不得自行捏造 origin／challenge JSON。
3. 經 authenticated IPC 送到 Electron main；main 將 peer identity、connection epoch 與 abort
   signal 以 out-of-band transport context 綁到 AuthenticationServices 專用可信 ingress。
4. 不直接呼叫目前以 browser WebAuthn `clientDataJSON` 為輸入的 `PasskeyCeremonyService.create/get`。
   應抽出並重用其中的 choice、UV、reprompt、generation 與 vault create/assert operation，新增
   接受系統 `clientDataHash` 的 adapter；assertion 直接簽署 `authenticatorData || clientDataHash`。
5. 私鑰、密碼、challenge 與 credential ID 不得進入一般 renderer。Renderer 只保留既有的安全
   選擇／核准 metadata UI。
6. 成功後 extension 以 `ASPasskeyAssertionCredential` 或
   `ASPasskeyRegistrationCredential` 完成系統 request。

`ASCredentialIdentityStore` 只寫入系統匹配需要的 metadata：password service identifier，或
Passkey 的 RP ID、username、credential ID、user handle 與 opaque record identifier。密碼與私鑰
永遠留在 BearWarden 加密 vault。每次 unlock、sync、item/passkey mutation、account switch 後重建
目前帳號的 index；lock 時不必刪除 identity metadata，但 extension 必須拒絕取用秘密並引導解鎖。

可參考 Bitwarden 官方 clients：

- [`apps/desktop/macos/autofill-extension/Info.plist`](https://github.com/bitwarden/clients/blob/main/apps/desktop/macos/autofill-extension/Info.plist)
- [`CredentialProviderViewController.swift`](https://github.com/bitwarden/clients/blob/main/apps/desktop/macos/autofill-extension/CredentialProviderViewController.swift)
- [`desktop_native/autofill_provider/README.md`](https://github.com/bitwarden/clients/blob/main/apps/desktop/desktop_native/autofill_provider/README.md)
- [`objc/.../autofill/commands/sync.m`](https://github.com/bitwarden/clients/blob/main/apps/desktop/desktop_native/objc/src/native/autofill/commands/sync.m)

## IPC 與 caller authenticity 威脅模型

不能使用 localhost HTTP/WebSocket，也不能信任 payload 自稱的 provider、origin 或 PID。建議採
Unix domain socket，放在目前使用者專屬、`0700` 的 app container／group container；每次 app
啟動建立新的 socket 與隨機 session nonce，並要求以下條件全部成立：

- socket peer 必須是同一 UID；連線後再以 macOS audit token／code-signing requirement 驗證
  Team ID、bundle ID 與 designated requirement，確認是 BearWarden appex。
- request ID、connection epoch、nonce、request digest 與 system request lifetime 一起綁定；
  replay、跨連線 response、重複完成與過期 request 全部拒絕。
- origin、RP ID、challenge 與 `clientDataJSON` 由系統 request 加上 extension 本身產生，不接受
  renderer 或任意 payload 宣告的 trusted identity。
- lock、account switch、sync mutation、appex disconnect、renderer crash、app quit 都 abort
  pending request 並提升 generation；late response 必須無法簽章或寫入。
- binary protocol 設定 frame、array、string、credential descriptor 與 timeout 上限；錯誤只回穩定
  code，不回秘密或原生 exception detail。
- app 若未執行，可由 appex 啟動，但在完成 code-signing 驗證、vault unlock 與 request rebind 前
  不得提供 credential。

正式散布時 host app、helper 與 appex 必須使用同一開發團隊的一致簽章，完成 hardened runtime、
notarization／Mac App Store provisioning；開發期 ad-hoc 簽章不可進 release artifact。

## 實作階段

1. 建立 Xcode host companion project 與 Credential Provider appex，先完成 password identity store
   sync 與無秘密 fixture。
2. 實作 Unix socket transport、audit token／code-signing 驗證、bounded codec 與 request abort。
3. 將 transport adapter 接到既有 Passkey ingress／ceremony，完成 assertion（讀取）與
   registration（寫入）。
4. electron-builder `afterPack`／`afterSign` 嵌入並簽署 appex，為主 app 與 appex 配置 entitlement
   與 provisioning profile。
5. 真機測試 Safari、Chrome stable、Firefox stable：建立、discoverable login、allowCredentials、
   conditional UI、拒絕、取消、lock/unlock、account switch、sync race、appex crash 與 app cold start。

Chrome 已透過 macOS AuthenticationServices 取得第三方 provider passkeys；Firefox 也使用 macOS
platform WebAuthn service，但仍要把每個 stable browser 版本納入 release regression matrix。一般
HTML 密碼欄不應假設 Chrome／Firefox 必定採用系統 password provider，因此 `Ctrl+\\` fallback
仍有存在價值。

## 密碼 Provider v1 介面（實作契約）

此節是原生端（appex、addon、打包）與 Electron main 端共用的固定契約。任一端要改，先改這裡。

### 已驗證的前提（2026-12-03，macOS 27 / Xcode 27.2）

- 開發期 profile 可由 `xcodebuild -allowProvisioningUpdates` 為 Team `B9L8C6DP9L` 自動建立；
  `net.gnehs.bearwarden` 與 `net.gnehs.bearwarden.credential-provider` 的 profile 都含
  autofill-credential-provider entitlement。
- 主 app 內的裸執行檔若帶受管 entitlement，會被 AMFI 以 `No matching profile found` 殺掉。
- `ASCredentialIdentityStore` 只接受 appex 外層主 app 的**主執行檔**行程；放在
  `Contents/Helpers` 的另一個 bundle（即使 bundle ID 與 profile 相同）讀到的 state 永遠是
  disabled。因此 identity store 必須由 Electron main 行程內的原生 addon 寫入。

- App ID 不需要開 App Groups capability。profile 不含 `com.apple.security.application-groups` 時，
  taskgated 會記錄 `Unsatisfied entitlements`，但 containermanagerd 仍以「簽章 Team 與 group 前綴
  相符」核准 Team 前綴 group container 的存取；appex 與主程式都已在 Safari 端對端驗證可用。
- 主程式必須經 LaunchServices（Finder、`open`）啟動。從 shell 直接執行 binary 時，負責行程是
  終端機，group container 的 `mkdir`／`listen` 會被 TCC 以 `EPERM` 拒絕。

### 識別碼

| 項目                                      | 值                                                                                                                               |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Team ID                                   | `B9L8C6DP9L`                                                                                                                     |
| 主 app bundle ID（僅 macOS，`mac.appId`） | `net.gnehs.bearwarden`                                                                                                           |
| appex bundle ID                           | `net.gnehs.bearwarden.credential-provider`                                                                                       |
| App Group                                 | `B9L8C6DP9L.net.gnehs.bearwarden`                                                                                                |
| Socket                                    | `~/Library/Group Containers/B9L8C6DP9L.net.gnehs.bearwarden/cp.sock`（`sun_path` 上限 104 bytes，檔名保持短）                    |
| appex 簽章 requirement                    | `identifier "net.gnehs.bearwarden.credential-provider" and anchor apple generic and certificate leaf[subject.OU] = "B9L8C6DP9L"` |

Windows／Linux 的 `appId` 維持 `com.bearwarden.app`，避免 NSIS GUID 與 AppUserModelID 變動。

### 原生 addon（`credential-provider.node`）

Packaged app 放在 `Contents/Resources/credential-provider.node`。只在 `process.platform ===
'darwin' && app.isPackaged` 且檔案存在時載入；開發模式的 Electron 沒有 entitlement，功能停用。

```ts
interface CredentialProviderNative {
  getState(): Promise<{ enabled: boolean; supportsIncrementalUpdates: boolean }>
  replaceIdentities(identities: readonly NativePasswordIdentity[]): Promise<void>
  removeAllIdentities(): Promise<void>
  /** 以 LOCAL_PEERTOKEN 取得 audit token，檢查同 UID 並以 requirement 驗證 peer 簽章。 */
  verifyPeer(fd: number, requirement: string): boolean
}

interface NativePasswordIdentity {
  type: 'domain' | 'url'
  identifier: string
  user: string
  recordIdentifier: string // login item id
  rank: number // 越大越優先（usageCount）
}
```

Promise 失敗時以 `Error` 的 `code` 帶 `disabled`、`internal`；不帶原生 exception 細節。

### Socket 與 framing

- Main 建立 App Group 目錄（`0700`）、移除舊 socket、`listen`、socket 檔 `0600`。
- 每條連線先以 `verifyPeer(socket._handle.fd, requirement)` 驗證，失敗立即關閉。
- 每條連線只承載一個 request 與一個 response，之後關閉。
- Frame：4 byte big-endian unsigned length + UTF-8 JSON。request 上限 16 KiB，response 上限
  256 KiB；超限、JSON 錯誤或 schema 不符一律回 `invalid-request` 後關閉。逾時 30 秒。

### 訊息（v1）

`ServiceIdentifier = { "type": "domain" | "url", "identifier": string }`，每個 request 1–8 個，
identifier 長度 ≤ 2048。domain 轉成 `https://<domain>/`，url 原樣交給既有
`discoverAutofillCandidates`／`performAutofill`。無法轉成 http(s) URL 的 service 略過；全部略過時
`list` 回空清單、`credential` 回 `not-found`。

Request：

```json
{ "v": 1, "op": "list", "services": [ServiceIdentifier] }
{ "v": 1, "op": "credential", "itemId": "<uuid>", "services": [ServiceIdentifier] }
```

Response：

```json
{ "v": 1, "ok": true, "items": [{ "id": "<uuid>", "name": "...", "username": "...", "reprompt": false }] }
{ "v": 1, "ok": true, "credential": { "username": "...", "password": "..." } }
{ "v": 1, "ok": false, "error": "locked" | "not-found" | "reprompt-required" | "invalid-request" | "unavailable" }
```

- `list` 合併所有 service 的候選並以 id 去重，最多 50 筆。vault 鎖定時回 `locked`，main 同時把
  主視窗帶到前景讓使用者解鎖。
- `credential` 在所有 service 中找到包含該 itemId 的那次 discovery，再以同一 URL、generation
  與 `updatedAt` 呼叫 `performAutofill`（reprompt validator 固定 false）。reprompt 項目回
  `reprompt-required`。

### Identity store 同步

- 來源：未刪除、未封存、`reprompt !== 1` 的 login；每個 http(s) URI 一筆。沒有 scheme 但含 `.` 的
  URI（例如 `example.org`）比照 URI matcher 視為 `https://`。match 為 domain／host
  或未設定時用 `domain` + hostname；exact／startsWith 用 `url`；regex／never 略過。
- 時機：unlock、mutation、sync 變更後，以及 provider 成功提供帳密後（usageCount 變動）（debounce），寫入前確認 generation 未變；lock 時保留；
  登出／重設 vault 時 `removeAllIdentities()`。`getState().enabled === false` 時略過。

### Appex 行為

- `prepareCredentialList(for:)`：顯示清單（載入中／清單／鎖定／未執行／空／錯誤）。選取後送
  `credential` 並 `completeRequest(withSelectedCredential:)`。
- `provideCredentialWithoutUserInteraction(for: ASCredentialRequest)`：直接送 `credential`；
  `locked`／`reprompt-required`／連線失敗時以 `userInteractionRequired` 取消。
- `prepareInterfaceToProvideCredential(for:)`：顯示鎖定狀態與「重試」。
- 連不上 socket 時顯示「開啟 BearWarden」，以 bundle ID 開啟主 app 後重試。

## 通行密鑰 Provider v2 介面（實作契約）

在 v1 之上新增通行密鑰。v1 的識別碼、socket、framing、peer 驗證全部沿用。

### 範圍

- 斷言（登入）與註冊（建立）。註冊只能加到網址與 `https://<rpId>` 相符的既有 login，沿用
  `discoverPasskeyCreationTargets` 的規則；沒有候選時回 `not-found`。新建 login 留待後續。
- 只支援 ES256（COSE `-7`）；`algorithms` 不含 `-7` 時回 `unsupported`。attestation 固定 `none`。
- rpId 必須是 vault 接受的小寫 ASCII；不合法時回 `invalid-request`。

### 訊息

二進位欄位一律 base64url（無 padding）。`clientDataHash` 必須解碼為 32 bytes；credential ID
1–1023 bytes；userHandle 1–64 bytes；陣列最多 64 筆。`userVerification` 為
`required` | `preferred` | `discouraged`。

Request：

```json
{ "v": 1, "op": "passkey-get", "rpId": "example.com", "clientDataHash": "<b64url>",
  "allowCredentialIds": ["<b64url>"], "userVerification": "preferred" }
{ "v": 1, "op": "passkey-create", "rpId": "example.com", "clientDataHash": "<b64url>",
  "userName": "alice", "userDisplayName": "Alice", "userHandle": "<b64url>",
  "excludeCredentialIds": ["<b64url>"], "algorithms": [-7], "userVerification": "required" }
```

`userDisplayName` 可省略，main 以 `userName` 代入。`allowCredentialIds` 為空時表示 discoverable
登入。

Response：

```json
{ "v": 1, "ok": true, "passkeyAssertion": { "credentialId": "<b64url>", "userHandle": "<b64url>",
  "authenticatorData": "<b64url>", "signature": "<b64url>" } }
{ "v": 1, "ok": true, "passkeyRegistration": { "credentialId": "<b64url>",
  "attestationObject": "<b64url>" } }
```

`passkeyAssertion.userHandle` 可以是空字串（credential 沒有儲存 user handle）。陣列欄位必填、可為空，
只有 `userDisplayName` 可省略。收到 passkey request 後，peer 的 EOF（含 half-close）視為取消，appex
等待回應時不得先 half-close。

錯誤碼在 v1 之外新增 `cancelled`（使用者在 BearWarden 拒絕或 UV 失敗）與 `unsupported`。

### 逾時與取消

- passkey request 的 deadline 為 180 秒（使用者需要在 BearWarden 選擇並驗證）；password request
  維持 30 秒。appex 的 socket 讀取逾時同樣分開設定。
- 連線在回應前關閉（appex 被系統或使用者取消）時，main 以該連線的 `AbortSignal` 中止 ceremony，
  核准對話框隨之關閉。lock 時沿用 v1 的 `locked` barrier。

### Main 端

- 新增 `bindAuthenticationServicesPasskeyRequest(payload, transportContext)`，與
  `bindPasskeyIngressRequest` 平行：不解析 `clientDataJSON`、不做 origin 驗證（系統已驗證網站與
  rpId 的關係），`clientDataHash` 直接使用；`requestDigest` 為 AS 欄位的 canonical SHA-256。
  coordinator 需要的替代值：`origin = https://<rpId>`、`challenge = clientDataHash`、
  `rpName = rpId`。transport context 的 provider 為 `macos-authentication-services`，binding 為
  每條連線的隨機 ID，epoch 為 server 啟動 epoch，signal 為該連線的 abort signal。
- `PasskeyCeremonyService` 新增系統入口（接受上述 snapshot），重用 choice、UV、reprompt、
  generation 與 `perform*`；回應不含 `clientDataJSON`。核准沿用主視窗的 `PasskeyApprovalDialog`。
- 註冊成功造成 vault mutation 後，排程 identity 同步。

### Identity store

`NativePasswordIdentity` 擴充為 discriminated union：

```ts
type NativeCredentialIdentity =
  | {
      kind: 'password'
      type: 'domain' | 'url'
      identifier: string
      user: string
      recordIdentifier: string
      rank: number
    }
  | {
      kind: 'passkey'
      rpId: string
      userName: string
      credentialId: string
      userHandle: string
      recordIdentifier: string
      rank: number
    }
```

`credentialId`、`userHandle` 為 base64url。addon 方法改名為 `replaceIdentities(identities:
readonly NativeCredentialIdentity[])`，passkey 轉成 `ASPasskeyCredentialIdentity`。來源為未刪除、
未封存、`reprompt !== 1` 的 login 中 discoverable 的 passkey。

### Appex

- `Info.plist` 增加 `ProvidesPasskeys`。
- `provideCredentialWithoutUserInteraction(for:)` 收到 `ASPasskeyCredentialRequest` 時一律以
  `userInteractionRequired` 取消（核准與 UV 在 BearWarden 主視窗進行）。
- `prepareInterfaceToProvideCredential(for:)` 收到 passkey request：以該 identity 的
  credentialID 為唯一 `allowCredentialIds` 送 `passkey-get`。
- `prepareCredentialList(for:requestParameters:)`：以 `allowedCredentials` 送 `passkey-get`。
- `prepareInterface(forPasskeyRegistration:)`：送 `passkey-create`，以
  `completeRegistrationRequest(using: ASPasskeyRegistrationCredential)` 完成。斷言以
  `completeAssertionRequest(using: ASPasskeyAssertionCredential)` 完成。
- 等待期間顯示「請在 BearWarden 中確認」與取消按鈕；取消時關閉連線並以 `userCanceled` 結束。
  `cancelled` 也以 `userCanceled` 結束；`locked`／`notRunning` 沿用 v1 的畫面與重試。

## 驗證碼 Provider 介面（實作契約）

在密碼 provider 之上，讓系統自動填寫在 `autocomplete="one-time-code"` 欄位提供登入項目的 TOTP。
需要 macOS 15；deployment target 維持 macOS 14，較舊的系統只是不提供驗證碼。

### 訊息

沿用 v1 的 `ServiceIdentifier`、URL 轉換、逾時（30 秒）與錯誤碼。

```json
{ "v": 1, "op": "one-time-code-list", "services": [ServiceIdentifier] }
{ "v": 1, "op": "one-time-code", "itemId": "<uuid>", "services": [ServiceIdentifier] }
```

```json
{ "v": 1, "ok": true, "items": [ListItem] }
{ "v": 1, "ok": true, "oneTimeCode": { "code": "123456" } }
```

- `one-time-code-list` 與 `list` 相同，但只列出存有 TOTP secret 的項目。
- `one-time-code` 走與 `credential` 相同的 discovery 與 `performAutofill` 路徑（URL、generation、
  `updatedAt` 重新驗證，reprompt 項目回 `reprompt-required`，成功後累加 usageCount）。項目沒有
  TOTP 時回 `not-found`，而且不呼叫 `performAutofill`；secret 無法產生驗證碼時回 `unavailable`。
- 驗證碼由 `performAutofill` 在 main 內以 `generateTotp` 產生，不會產生 secret 以外的新資料流。

### Identity store

- 每筆 password identity 所在的 login 若存有 TOTP，同一個 service 再登記一筆
  `{ kind: 'one-time-code', type, identifier, label, recordIdentifier, rank }`，`label` 取使用者
  名稱，沒有時取項目名稱。不含 TOTP secret 或驗證碼。
- Addon 在 macOS 15 以上建立 `ASOneTimeCodeCredentialIdentity`；macOS 14 略過這類 identity，不讓
  整批寫入失敗。

### Appex

- `Info.plist` 增加 `ProvidesOneTimeCodes`。
- `prepareOneTimeCodeCredentialList(for:)` 送 `one-time-code-list` 並顯示清單，選取後送
  `one-time-code`。
- `provideCredentialWithoutUserInteraction(for:)` 與 `prepareInterfaceToProvideCredential(for:)`
  收到 `ASOneTimeCodeCredentialIdentity` 時送 `one-time-code`，錯誤處理與密碼相同。
- 以 `completeOneTimeCodeRequest(using: ASOneTimeCodeCredential)` 完成。
