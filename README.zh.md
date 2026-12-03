# BearWarden

[English](README.md) | **繁體中文**

> [!CAUTION]
>
> ## 重要警告與免責聲明
>
> BearWarden 目前仍是實驗性軟體，包含大量以即興編碼（vibe coding）方式產生或修改的程式碼。**使用前請先以其他可信任的方式完整備份你的密碼庫，並確認備份可以正常還原。請勿將 BearWarden 作為任何重要密碼或資料的唯一副本。**
>
> 本軟體未經任何獨立的密碼學審查、安全稽核或安全認證，可能包含導致密碼、附件、金鑰或整個密碼庫意外遺失、損毀、刪除、外洩或遭竊的缺陷。下載、安裝或使用本軟體，即表示你已了解並自行承擔上述風險。
>
> 在適用法律允許的最大範圍內，開發者與貢獻者不對因使用或無法使用本軟體所造成的任何資料遺失、帳號遭盜用、財務損失或其他直接或間接損害負責。

BearWarden 是一個以「快速找到、安心使用」為核心的桌面密碼管理器。介面採三欄式工作流程，支援搜尋、收藏、最近使用排序，以及把登入項目拖放到資料夾中整理。

![BearWarden 三欄式密碼庫介面，左側為項目分類與資料夾，中間為項目清單，右側為所選項目的詳細資料](docs/assets/bearwarden-overview.png)

> 截圖為開發中的 Beta 版本，介面與功能可能持續調整。

## 安裝

### macOS（Homebrew）

```bash
brew install --cask gnehs/tap/bearwarden
```

## 已實作範圍

- 以主密碼建立、解鎖與鎖定本機密碼庫
- 登入項目的新增、檢視、編輯與刪除
- 每個登入項目可保存有順序的多個 URI，並設定 Bitwarden 相容的 URI match 規則
- 設定帳號層級的自訂與內建等效網域；passkey 建立選擇器會以目前 origin、URI match 與等效網域篩選登入項目
- 最多保留 5 個彼此隔離的本機帳號；可依穩定本機代碼重新排序，帳號切換會先鎖定目前密碼庫再完整重新啟動，非目前帳號則可經明確確認後安全移除本機資料
- 保存最近 5 筆密碼／隱藏欄位歷史；詳情只顯示安全計數，確認明文警告與必要的主密碼重新提示後才讀取
- 垃圾桶、項目還原、永久刪除與清空垃圾桶，並支援所選項目的批次移入、還原與永久刪除
- 項目複製、封存、取消封存與封存篩選，並支援批次移動、封存與取消封存
- 資料夾的新增、重新命名、排序與刪除
- 拖放登入項目到資料夾，以及鍵盤可操作的移動選單
- 全域搜尋、收藏、使用頻率、最近使用與最近修改排序
- macOS 系統自動填寫來源（簽章版、macOS 14 以上）：在「系統設定 → 一般 → 自動填寫與密碼」啟用 BearWarden 後，可在 Safari 與原生 App 填入密碼，並在 Safari 與 Chrome 建立和使用通行密鑰；在系統視窗選好的通行密鑰會直接進入 Touch ID 驗證。macOS 15 以上，系統也會在驗證碼欄位提供登入項目的 TOTP 驗證碼。
- macOS 實驗性 `Ctrl+\\` 跨瀏覽器自動填入：以使用者授權的 Accessibility 讀取 Safari、Chrome、Edge、Arc、Brave、Vivaldi、Opera 或 Firefox 目前網址，單筆直接填入、多筆顯示鍵盤可操作的快速選擇器；填入前會重驗瀏覽器簽章、網址、欄位位置與密碼欄語意，無固定官方簽章的 Chromium 社群 build 不在支援範圍
- 密碼預設遮蔽、明確揭露、複製及開啟網站
- 產生 Bitwarden 相容的一次性驗證碼，支援 Base32、`otpauth://` 自訂演算法／位數／週期與 Steam Guard；無效或未來格式仍可原樣同步
- 新增 SSH Key 項目時由主程序安全產生 Ed25519 金鑰，或從剪貼簿匯入 OpenSSH／PKCS#8 的 Ed25519、RSA 與 ECDSA 私鑰（含密碼保護），並正規化為相符的 OpenSSH 私鑰、公鑰與 `SHA256:` 指紋
- 內建 SSH Agent，可列舉並簽署 Ed25519、RSA SHA-2 與 ECDSA P-256／P-384／P-521 金鑰；支援每次詢問、自動核准或鎖定前記住，以及經驗證的 forwarding host scope
- 本機安全產生密碼、EFF 長單字密語、隨機使用者名稱、Plus Address 與 Catch-all Email；最近 200 筆結果保存在加密歷史中
- 匯入 Bitwarden JSON，並可匯出受獨立密碼保護的 JSON、Bitwarden 相容明文附件 ZIP，或 BearWarden 加密完整備份
- 支援主密碼重新提示；短效授權只存在主程序，並綁定視窗、項目集合與密碼庫世代
- Electron renderer sandbox、context isolation、具名 IPC 與外部網址驗證
- 系統鎖定或休眠時自動鎖定密碼庫
- 直接與 Bitwarden Cloud 或 Vaultwarden 雙向同步，不依賴 `bw` CLI
- 同步個人密碼庫項目、資料夾、多 URI／match、密碼歷史、重新提示、封存與垃圾桶狀態，並以衝突副本避免覆蓋資料
- 以 SignalR MessagePack 接收 Bitwarden／Vaultwarden 即時通知；遠端變更會合併成 authoritative full sync，斷線重連後也會補同步
- 個人文字 Send 的端到端加密同步、建立／編輯／移除密碼／刪除；檔案 Send metadata 同步與主程序 Direct multipart 建立／上傳；以及由主程序複製分享連結
- 同步附件的解密檔名、大小與 legacy 狀態，並可安全上傳、下載、刪除及修復 legacy 附件；操作提供進度與主動取消，金鑰、短效網址、檔案路徑與內容只存在主程序

## 資料安全模型

- 主密碼不寫入磁碟。
- 密碼庫使用密碼型 KDF 衍生的金鑰與 authenticated encryption 加密後才寫入 app data。
- 每次寫入先建立權限為 `0600` 的暫存檔，再以原子替換更新密碼庫。
- 移除本機帳號會先寫入不含個資的 journal、提交 registry 並 checkpoint primary／backup，之後才把帳號目錄隔離成 tombstone 並刪除；中斷時會在下次啟動安全續作，且不影響伺服器帳號。
- renderer 不具 Node.js、任意 IPC 或檔案系統能力；登入清單不包含密碼。
- 匯入／匯出的路徑與檔案內容只由主程序處理；備份以 `0600` 暫存檔、fsync 與原子替換寫入。
- SSH 私鑰匯入只在主程序讀取一次剪貼簿；renderer 僅取得綁定視窗與密碼庫世代的短效單次 token、公鑰及指紋，鎖定、取消、逾期或程式結束都會清除未完成 session。
- SSH Agent 的私鑰、public key blob 與待簽內容只留在主程序；renderer 僅收到項目名稱、指紋、用途與 forwarding 狀態。每次核准使用短效單次 grant，鎖定、停用、renderer reload 或逾時都會失效。
- 附件上傳會在主程序建立獨立金鑰與 authenticated type-2 加密 envelope，再依伺服器指定的 Direct 或 Azure 流程傳送；下載會重新取得短效網址、先驗證 metadata，再於主程序驗證 HMAC／解密，並以 `0600` 暫存檔與原子替換寫入。上傳、下載、刪除與 legacy Fix 支援進度、主動取消及鎖定中止，明文 Buffer 用畢後會清除。
- 附件以 1 MiB chunk 在主程序串流加解密，支援 Bitwarden 桌面端同級的 500 MiB 明文上限；加密 envelope 只落在權限為 `0600` 的短生命週期暫存檔，驗證、取消或失敗後都會清除。
- BearWarden `.bwbackup` 會以獨立備份密碼加密個人項目與附件，逐段驗證、支援中斷續傳與原子完成，並可在還原前完整預檢。這是 BearWarden 的完整備份格式，不是 Bitwarden 相容 ZIP。
- Bitwarden 附件 ZIP 依官方個人密碼庫格式串流建立 `data.json` 與附件目錄，輸出本身完全未加密；只應儲存在受信任的加密磁碟，使用後應安全刪除。
- 受重新提示保護的項目清單不包含使用者名稱、URI 或 TOTP 中繼資料；主密碼驗證後取得的 capability 會在 60 秒後失效。
- 鎖定時會清除主程序內的金鑰與已解密資料。

Bitwarden 的 Password Manager SDK 目前不是公開穩定 API，因此本專案沒有把 `@bitwarden/sdk-napi`（Secrets Manager SDK）誤用為個人密碼庫資料層。

### Windows 遠端桌面與畫面擷取保護

「設定 → 安全性 → 禁止螢幕截圖」預設為關閉。啟用後，Windows 會把 BearWarden 視窗排除在螢幕擷取之外；使用遠端桌面、螢幕分享或錄影工具時，視窗可能完全不可見，只留下工作列圖示。若發生此情況，請回到本機 Windows 工作階段關閉此選項，再重新連線。開發模式固定停用這項保護，讓 `pnpm dev` 可透過遠端桌面正常除錯。

## SSH Agent

在「設定 → SSH Agent」啟用後，BearWarden 會依 [Bitwarden SSH Agent 的使用模型](https://bitwarden.com/help/ssh-agent/)讓 OpenSSH 與 Git 使用密碼庫中的 SSH Key。Agent 在密碼庫鎖定時仍可回應；第一次解鎖前會要求開啟 BearWarden，之後可列出已快取的公開身分，但每次實際簽署仍必須解鎖。

macOS／Linux 預設 socket 是 `~/.bearwarden-ssh-agent.sock`。在要使用的 shell 執行設定頁提供的指令：

```bash
export SSH_AUTH_SOCK="$HOME/.bearwarden-ssh-agent.sock"
```

若要改變 BearWarden 建立 socket 的位置，請在啟動 BearWarden 前設定 `BEARWARDEN_SSH_AUTH_SOCK`，再把相同路徑指定給 `SSH_AUTH_SOCK`。自訂 socket 必須位於可信任且可寫入的位置；BearWarden 只會移除已確認失效的 socket，拒絕 symlink 或一般檔案，並把新 socket 權限設為 `0600`。

Windows 使用 OpenSSH 固定的 `\\.\pipe\openssh-ssh-agent` named pipe。啟用前需停用系統的 OpenSSH Authentication Agent，避免 pipe 被另一個 agent 佔用。

「鎖定前記住」會分別記住本機請求與經 `session-bind@openssh.com` 驗證的 forwarding 主機；沒有已驗證主機指紋的 forwarding 要求不會被記住。項目啟用主密碼重新提示時，無論選擇哪種 Agent 核准策略，都仍需重新輸入主密碼。

## 匯入、互通匯出與加密備份

在「設定 → 資料可攜性」可匯入未加密或受密碼保護的 Bitwarden JSON，也可建立受獨立密碼保護的可攜 JSON、包含附件的 Bitwarden 相容明文 ZIP，或可續傳還原的 BearWarden 加密 `.bwbackup`。所有匯出都會先在主程序重新驗證目前的主密碼；備份密碼不會成為 BearWarden 主密碼，明文 ZIP 則明確不接受備份密碼。

匯入遵循 Bitwarden 的不去重語意：每個資料夾與項目都會取得新的本機 ID，撞名資料夾會加上 `Imported` 後綴；JSON 匯入會略過垃圾桶項目。JSON 匯出不包含垃圾桶、附件或 Sends，附件 ZIP 也依官方規則排除垃圾桶與 Sends。官方目前只提供附件 ZIP 匯出，沒有能無損批次還原附件的 ZIP 匯入格式，因此 BearWarden 不會用可能有歧義的項目名稱猜測附件歸屬；完整還原請使用 `.bwbackup`。帳號限制型加密 JSON 綁定原帳號金鑰，無法跨帳號攜帶，因此目前只支援[官方所述的 password-protected encrypted export](https://bitwarden.com/help/encrypted-export/)；其 PBKDF2 與 Argon2id KDF 均可匯入，格式與限制以 [Bitwarden Import Data](https://bitwarden.com/help/import-data/) 為準。

## Bitwarden／Vaultwarden 同步

BearWarden 直接實作 Bitwarden 桌面客戶端使用的登入、KDF、端對端加密與同步流程，
不需要另外安裝 `bw`。這是相容性協定而非穩定的公開 API，因此升級時必須以 Bitwarden
Cloud 與支援中的 Vaultwarden 版本執行相容測試。

在 BearWarden 左側欄開啟「Bitwarden 同步」後：

- Bitwarden Cloud 的伺服器網址填 `https://bitwarden.com`。
- Vaultwarden 填部署站台的 HTTPS 根網址；開發測試僅後端允許 loopback HTTP。
- 主密碼登入支援 PBKDF2／Argon2id、可重新寄送的新裝置電子郵件驗證，以及 Authenticator、Email、YubiKey OTP 或 WebAuthn 安全金鑰第二步驗證。伺服器核發的記住第二步驗證 token 只會存於加密的 direct-sync session，伺服器拒絕後便會清除。這裡的 WebAuthn 是第二步驗證，不是 Bitwarden 的 WebAuthn／PRF 無密碼登入。Duo 與 Organization Duo 登入會在系統瀏覽器開啟 Duo Universal Prompt，完成後貼上 Duo 返回頁面的網址，BearWarden 會先核對 state 再完成登入。
- 尚不支援 SSO、Key Connector、Trusted Device Encryption 與 API key 登入。已登入且已解鎖的 BearWarden 可在核對驗證片語後，核准或拒絕另一台裝置的 Login with Device 請求。
- 已設定同步的帳戶需要重新登入時，可改用「使用裝置登入」，由另一台已登入的 Bitwarden 或 BearWarden 裝置核准，不必輸入主密碼；兩步驟驗證仍照常進行。首次連線無法使用，因為 Bitwarden 與 Vaultwarden 只接受已註冊於帳戶之裝置送出的請求。
- 可列出、新增與逐把移除帳號 FIDO2 第二步登入安全金鑰；登入與註冊的 challenge、assertion、attestation 及 server verification token 只在受限的主程序視窗中處理，不會進入主要 renderer。
- 連線後會顯示 Email 驗證與雙重驗證狀態；未驗證時可要求伺服器重新寄送驗證信。
- 可在主程序重新驗證主密碼後複製個人 API Client ID／Secret，或經二次確認輪替；Secret 不會回傳 renderer 或寫入密碼庫，剪貼簿最晚 30 秒清除。

主密碼不會寫入 BearWarden 密碼庫或設定；只在登入或解鎖時於主程序記憶體使用，
衍生金鑰在鎖定時清除。登入 token、同步設定與 ID 對應只存放在已加密的本機密碼庫內。

目前同步範圍包含個人密碼庫的 items、folders、封存、垃圾桶、附件、文字 Send、檔案 Send metadata 與 Direct multipart 建立／上傳／下載、帳號等效網域，以及 Organizations、provider Organizations、Collections 與共享 cipher 的只讀鏡像。同步也會優先讀取 `PoliciesNew`（必要時回退 legacy `Policies`），並在受影響的操作邊界執行 Password Generator、Remove Unlock with PIN、Disable Send、Disable Personal Vault Export、Organization Data Ownership、Restricted Item Types 與 Maximum Vault Timeout 政策。檔案 Send 建立後的編輯、Azure 檔案 Send transport、獨立公開接收頁與進階接收者驗證尚不支援。Emergency Access 目前可讀取 trusted／granted 狀態，但不會執行邀請、接管或金鑰輪替。附件 metadata 以 server 為準，支援安全上傳、下載、刪除及 legacy Fix；等效網域可在設定頁編輯自訂群組及排除伺服器內建群組。組織頁可依組織與 Collection 篩選共享項目，密碼可見性由 server 權限決定，shared item 不會進入個人 merge 或寫入流程。主程序會連線至官方 SignalR MessagePack notification hub，忽略本裝置事件，並在遠端變更、首次連線與重連後要求 authoritative full sync；目前尚未套用官方客戶端逐事件更新 cipher／folder／Send 的 incremental sync。通知服務停用或暫時無法連線不會妨礙手動同步。Passkey 可安全同步、顯示與刪除。macOS 14 以上的簽章版會註冊 AuthenticationServices credential provider，Safari、Chrome 與原生 App 可透過系統自動填寫使用 BearWarden 的密碼與通行密鑰；目前建立通行密鑰時，會加到網址與 RP 相符的既有登入項目。同步的自訂欄位可在項目詳情安全地顯示與編輯。不支援的 cipher type 與不相容的帳號模式會 fail closed，顯示原因明確且已去敏感資訊的診斷報告，不會再被靜默略過或暴露伺服器資料。附件主要流程已有自動化 fixture 覆蓋，但 live server 相容驗證仍是後續工作。完整支援矩陣、實作邊界與後續順序記錄於 [`docs/vaultwarden-feature-gap.md`](docs/vaultwarden-feature-gap.md)。
更新既有 login 時，direct connector 會保留 BearWarden 未支援的遠端欄位。若兩端同時修改，
遠端版本會保留為主要項目，本機修改會另建 `(BearWarden conflict)` 副本。

目前支援 V1 AES-CBC-HMAC 與 Account Encryption V2 個人密碼庫。V2 會嚴格驗證
COSE/XChaCha20-Poly1305、Ed25519 或 ML-DSA-44 security state、簽署的公開金鑰，以及包裝的
帳號私鑰；新版個人項目的 `Cipher.data` SealedCipherBlob 也支援舊版 XChaCha envelope 與目前的
AES-256-GCM data envelope。驗證失敗時不會暴露資料或執行遠端寫入。Key Connector、
SSO／Trusted Device Encryption 仍會保持同步鎖定，且不會降級使用 legacy key。

## 開發

需求：Node.js 24.13.1 以上、pnpm 11.28.2。

```bash
pnpm install --frozen-lockfile
pnpm dev
```

Electron 43 之後會在第一次使用時下載平台 binary。`pnpm dev` 與 `pnpm start`
會先執行官方的 `install-electron`，避免 electron-vite 在 binary 尚未就緒時誤判為
`Electron uninstall`。

### 多國語言

Renderer 訊息以英文作為 source text，並由 Lingui catalog 提供英文、簡體中文、
繁體中文與日文。變更使用者可見文案後，請更新並驗證 catalog：

```bash
pnpm i18n:extract
pnpm i18n:compile
```

## 驗證

```bash
pnpm lint
pnpm typecheck
pnpm test
pnpm build
pnpm build:unpack
pnpm audit --prod
```

## 封裝

```bash
pnpm build:mac
pnpm build:win
pnpm build:linux
```

正式發佈前仍需在對應作業系統完成簽章、公證、安裝與升級路徑測試。
