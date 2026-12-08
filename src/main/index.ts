import { dirname, join } from 'node:path'
import {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  globalShortcut,
  nativeTheme,
  Notification,
  powerMonitor,
  screen,
  session,
  shell
} from 'electron'
import { DEFAULT_AUTOFILL_SHORTCUT, type AutofillShortcut } from '../shared/autofill-shortcuts'
import {
  IPC_EVENTS,
  type AutofillFeatureStatus,
  type SshAgentPromptBehavior,
  type SshAgentStatus,
  type SshAgentStatusErrorCode,
  type SyncStatus
} from '../shared/vault-contract'
import { BitwardenDirectClient } from './bitwarden-direct'
import { AutoSyncCoordinator } from './auto-sync-coordinator'
import {
  BitwardenNotificationCoordinator,
  type BitwardenAuthRequestNotification
} from './bitwarden-notifications'
import { AppSettingsService } from './app-settings'
import { AutofillShortcutRegistration } from './autofill-shortcut-registration'
import { AppUpdaterController } from './app-updater'
import { registerSyncDiagnosticClipboard } from './sync-diagnostic-clipboard'
import { EncryptedVaultStore } from './encrypted-vault-store'
import { EncryptedImageCache } from './encrypted-image-cache'
import { ErrorLogService } from './error-log'
import { FocusTouchIdUnlockController } from './focus-touch-id-unlock'
import { installApplicationMenu } from './application-menu'
import { registerApplicationMenuIpc } from './application-menu-ipc'
import {
  initializeMainI18n,
  initializeMainI18nFromPreference,
  translateMain,
  type MainMessageId
} from './i18n'
import { windowChromeOptions } from './window-chrome'
import { registerVaultIpc, RepromptAuthorizationStore } from './vault-ipc'
import {
  handleIpc,
  isTrustedVaultSender,
  onIpcSend,
  sendIpcEvent,
  type IpcDisposer
} from './typed-ipc'
import { VaultService } from './vault-service'
import { VaultAttachmentFileService } from './vault-attachment-files'
import { VaultPortabilityService } from './vault-portability'
import { SshKeyImportSessionStore } from './ssh-key-import-session'
import { SshAgentCoordinator } from './ssh-agent-coordinator'
import { SshAgentRendererBridge } from './ssh-agent-renderer-bridge'
import { SshAgentServer } from './ssh-agent-server'
import { PasskeyCeremonyService } from './passkey-ceremony-service'
import { PasskeyRendererBridge } from './passkey-renderer-bridge'
import { AccountWebAuthnWindowController } from './account-webauthn-window'
import { AccountWebAuthnRegistrationWindowController } from './account-webauthn-registration-window'
import { SensitiveClipboard } from './sensitive-clipboard'
import { TwoFactorDirectoryCache } from './two-factor-directory-cache'
import { bootstrapAccountStorage } from './account-storage-bootstrap'
import { AccountRegistryStore } from './account-registry'
import { AccountSwitchService } from './account-switch-service'
import { AccountRemovalJournal } from './account-removal-journal'
import { clearPendingInitializationMarker } from './account-storage-initialization-marker'
import { VaultTimeoutCoordinator } from './vault-timeout-coordinator'
import { AutofillCoordinator } from './autofill-coordinator'
import { MacOSAutofillAdapter } from './macos-autofill-adapter'
import {
  CREDENTIAL_PROVIDER_PEER_REQUIREMENT,
  credentialProviderSocketPath,
  loadCredentialProviderNative
} from './credential-provider/native'
import {
  CredentialProviderServer,
  PASSKEY_PROVIDER_REQUEST_TIMEOUT_MS
} from './credential-provider/server'
import { CredentialIdentitySync } from './credential-provider/identity-sync'
import { prepareDevelopmentUserData } from './development-user-data'
import icon from '../../resources/icon.png?asset'

if (!app.isPackaged) {
  // Keep development vaults, Chromium state, and the single-instance lock isolated from an
  // installed BearWarden. Electron requires an overridden userData directory to exist first.
  const developmentUserData = `${app.getPath('userData')}-development`
  prepareDevelopmentUserData(developmentUserData)
  app.setPath('userData', developmentUserData)
  // Never copy the old path automatically: it may contain a real packaged vault.
  console.warn(
    '[BearWarden dev] Using isolated development data. Existing non-development data was not migrated.'
  )
}

const errorLog = new ErrorLogService(join(app.getPath('userData'), 'logs', 'errors.log'), {
  showItemInFolder: (path) => shell.showItemInFolder(path)
})
errorLog.install()

const hasSingleInstanceLock = app.requestSingleInstanceLock()
if (!hasSingleInstanceLock) app.quit()
else app.on('second-instance', () => showOrCreateMainWindow())
app.enableSandbox()

let mainWindow: BrowserWindow | null = null
let mainInitializationComplete = false
let pendingMainWindowRequest = false
let vault: VaultService | null = null
let portability: VaultPortabilityService | null = null
let settings: AppSettingsService | null = null
let appUpdater: AppUpdaterController | null = null
let disposeSyncDiagnosticClipboard: (() => void) | null = null
let vaultTimeoutCoordinator: VaultTimeoutCoordinator | null = null
let autoSync: AutoSyncCoordinator | null = null
let serverNotifications: BitwardenNotificationCoordinator | null = null
let sshKeyImportSessions: SshKeyImportSessionStore | null = null
let sshAgentCoordinator: SshAgentCoordinator | null = null
let sshAgentBridge: SshAgentRendererBridge | null = null
let sshAgentServer: SshAgentServer | null = null
let passkeyCeremonyService: PasskeyCeremonyService | null = null
let passkeyRendererBridge: PasskeyRendererBridge | null = null
let accountWebAuthnController: AccountWebAuthnWindowController | null = null
let accountWebAuthnRegistrationController: AccountWebAuthnRegistrationWindowController | null = null
let autofillCoordinator: AutofillCoordinator | null = null
let autofillAdapter: MacOSAutofillAdapter | null = null
let autofillWindow: BrowserWindow | null = null
let credentialProviderServer: CredentialProviderServer | null = null
let credentialIdentitySync: CredentialIdentitySync | null = null
const autofillShortcutRegistration = new AutofillShortcutRegistration(
  globalShortcut,
  DEFAULT_AUTOFILL_SHORTCUT,
  () => void autofillCoordinator?.trigger()
)
let repromptAuthorizations: RepromptAuthorizationStore | null = null
let twoFactorDirectory: TwoFactorDirectoryCache | null = null
let contentProtectionEnabled = true
let vaultLockGeneration = 0
let rendererHandlesLockRequests = false
let sshAgentEnabled = false
let sshAgentPromptBehavior: SshAgentPromptBehavior = 'always'
let sshAgentLifecycleState: SshAgentStatus['state'] = 'stopped'
let sshAgentLastError: SshAgentStatusErrorCode | undefined
let sshAgentLifecycle = Promise.resolve()
let sshAgentLifecycleEpoch = 0
let shutdownPending: Promise<void> | null = null
let shutdownComplete = false
let servicesDisposed = false
let disposeVaultIpc: IpcDisposer | null = null
let disposeApplicationMenuIpc: IpcDisposer | null = null
const SHUTDOWN_GRACE_PERIOD_MS = 3_000
/**
 * Services are disposed before the final quit, so a quit that does not complete would leave a
 * running process whose settings, updater and vault services reject every request.
 */
const SHUTDOWN_EXIT_DEADLINE_MS = 5_000
const autofillAvailable = process.platform === 'darwin'
const startAtLoginAvailable =
  app.isPackaged && (process.platform === 'darwin' || process.platform === 'win32')
const rendererWebPreferences: Electron.WebPreferences = {
  preload: join(__dirname, '../preload/index.js'),
  sandbox: true,
  contextIsolation: true,
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  nodeIntegrationInSubFrames: false,
  webSecurity: true,
  allowRunningInsecureContent: false,
  webviewTag: false,
  navigateOnDragDrop: false,
  spellcheck: false
}

function applySshAgentSettings(settings: {
  enabled: boolean
  promptBehavior: SshAgentPromptBehavior
}): void {
  sshAgentEnabled = settings.enabled
  sshAgentPromptBehavior = settings.promptBehavior
  sshAgentLifecycleEpoch += 1
  if (!settings.enabled) {
    sshAgentBridge?.cancelAll()
    sshAgentCoordinator?.reset()
  }
  publishSshAgentStatus()
  scheduleSshAgentLifecycle()
}

function applyAutofillSettings({
  enabled,
  shortcut
}: {
  enabled: boolean
  shortcut: AutofillShortcut
}): boolean {
  if (!autofillAvailable || !enabled) {
    autofillCoordinator?.cancel()
    autofillShortcutRegistration.apply(false, shortcut)
    return true
  }
  return autofillShortcutRegistration.apply(true, shortcut)
}

async function getAutofillFeatureStatus(prompt = false): Promise<AutofillFeatureStatus> {
  const available = autofillAvailable
  // A conflicting app may release the shortcut after BearWarden starts; status refresh doubles as a
  // safe retry so the user does not have to toggle the feature off and on again.
  if (
    available &&
    autofillShortcutRegistration.enabled &&
    !autofillShortcutRegistration.registered
  ) {
    autofillShortcutRegistration.retry()
  }
  let accessibilityTrusted = false
  if (available && autofillAdapter) {
    accessibilityTrusted = await autofillAdapter.permission(prompt).catch(() => false)
  }
  return {
    available,
    enabled: available && autofillShortcutRegistration.enabled,
    shortcutRegistered: available && autofillShortcutRegistration.registered,
    accessibilityTrusted
  }
}

function sshAgentErrorCode(error: unknown, operation: 'start' | 'stop'): SshAgentStatusErrorCode {
  const code = error instanceof Error ? (error as NodeJS.ErrnoException).code : undefined
  const message = error instanceof Error ? error.message : ''
  if (message === 'SSH_AGENT_SOCKET_IN_USE') return 'SOCKET_IN_USE'
  if (message === 'SSH_AGENT_SOCKET_PATH_UNSAFE') return 'SOCKET_PATH_UNSAFE'
  if (
    message === 'SSH_AGENT_SOCKET_PATH_CHANGED' ||
    message === 'SSH_AGENT_SOCKET_REPLACEMENT_RESTORE_FAILED'
  ) {
    return 'SOCKET_PATH_CHANGED'
  }
  if (code === 'EACCES' || code === 'EPERM') return 'SOCKET_PERMISSION_DENIED'
  if (process.platform === 'win32' && code === 'EADDRINUSE') return 'PIPE_IN_USE'
  return operation === 'start' ? 'START_FAILED' : 'STOP_FAILED'
}

function publishSshAgentStatus(): void {
  const serverStatus = sshAgentServer?.status
  sshAgentBridge?.updateStatus({
    enabled: sshAgentEnabled,
    running: serverStatus?.running ?? false,
    state: sshAgentLifecycleState,
    ...(serverStatus?.socketPath === undefined ? {} : { endpoint: serverStatus.socketPath }),
    identityCount: sshAgentCoordinator?.identityCount ?? 0,
    ...(sshAgentLastError === undefined ? {} : { lastError: sshAgentLastError })
  })
}

function scheduleSshAgentLifecycle(): void {
  const lifecycleEpoch = sshAgentLifecycleEpoch
  sshAgentLifecycle = sshAgentLifecycle
    .then(async () => {
      if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
      const server = sshAgentServer
      const currentVault = vault
      if (!server || !currentVault) return
      const vaultStatus = await currentVault.status()
      if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
      const shouldRun = sshAgentEnabled && vaultStatus.state !== 'uninitialized'
      if (!shouldRun) {
        sshAgentBridge?.cancelAll()
        sshAgentCoordinator?.reset()
        try {
          await server.stop()
          sshAgentLifecycleState = 'stopped'
          sshAgentLastError = undefined
        } catch (error) {
          if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
          sshAgentLifecycleState = 'error'
          sshAgentLastError = sshAgentErrorCode(error, 'stop')
        } finally {
          // A refresh that raced with teardown must not leave an AFU public cache behind.
          sshAgentCoordinator?.reset()
        }
        if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
        publishSshAgentStatus()
        return
      }

      sshAgentLifecycleState = 'starting'
      sshAgentLastError = undefined
      publishSshAgentStatus()
      try {
        if (vaultStatus.state === 'unlocked') await sshAgentCoordinator?.onUnlocked()
        if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
        await server.start()
        if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
        sshAgentLifecycleState = 'ready'
      } catch (error) {
        if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
        sshAgentLifecycleState = 'error'
        sshAgentLastError = sshAgentErrorCode(error, 'start')
      }
      publishSshAgentStatus()
    })
    .catch(() => {
      if (lifecycleEpoch !== sshAgentLifecycleEpoch) return
      sshAgentLifecycleState = 'error'
      sshAgentLastError = 'START_FAILED'
      publishSshAgentStatus()
    })
}

function focusMainWindow(): void {
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  if (window.isMinimized()) window.restore()
  if (!window.isVisible()) window.show()
  if (!window.isFocused()) {
    window.flashFrame(true)
    window.once('focus', () => {
      if (!window.isDestroyed()) window.flashFrame(false)
    })
  }
  window.focus()
}

function showOrCreateMainWindow(): void {
  if (!mainInitializationComplete) {
    pendingMainWindowRequest = true
    return
  }
  if (!mainWindow || mainWindow.isDestroyed()) mainWindow = createWindow()
  focusMainWindow()
}

async function refreshSshAgentAfterUnlock(): Promise<void> {
  const coordinator = sshAgentCoordinator
  if (!coordinator) return
  if (!sshAgentEnabled) {
    sshAgentBridge?.notifyUnlocked()
    return
  }
  try {
    await coordinator.onUnlocked()
    publishSshAgentStatus()
  } finally {
    sshAgentBridge?.notifyUnlocked()
  }
}

function refreshSshAgentAfterVaultChange(): void {
  const coordinator = sshAgentCoordinator
  if (!coordinator || !sshAgentEnabled) return
  void coordinator
    .refreshIdentities()
    .then(() => publishSshAgentStatus())
    .catch(() => undefined)
}

function cancelAccountWebAuthnCeremony(): void {
  accountWebAuthnController?.cancel()
  accountWebAuthnRegistrationController?.cancel()
}

function hideAutofillWindow(): void {
  const window = autofillWindow
  if (window && !window.isDestroyed()) window.hide()
}

function showAutofillWindow(): void {
  const window = getOrCreateAutofillWindow()
  const display = screen.getDisplayNearestPoint(screen.getCursorScreenPoint())
  const { x, y, width } = display.workArea
  const [windowWidth] = window.getSize()
  window.setPosition(Math.round(x + (width - windowWidth) / 2), y + 72, false)
  window.show()
  window.focus()
}

function getOrCreateAutofillWindow(): BrowserWindow {
  const existing = autofillWindow
  if (existing && !existing.isDestroyed()) return existing
  const window = new BrowserWindow({
    width: 620,
    height: 430,
    minWidth: 520,
    minHeight: 320,
    maxWidth: 720,
    maxHeight: 560,
    show: false,
    frame: false,
    transparent: true,
    resizable: true,
    maximizable: false,
    minimizable: false,
    fullscreenable: false,
    skipTaskbar: true,
    alwaysOnTop: true,
    hasShadow: true,
    webPreferences: rendererWebPreferences
  })
  window.setAlwaysOnTop(true, 'floating')
  window.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true })
  window.setContentProtection(app.isPackaged && contentProtectionEnabled)
  window.webContents.on('will-navigate', (event) => event.preventDefault())
  window.webContents.on('will-attach-webview', (event) => event.preventDefault())
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.on('blur', () => {
    if (autofillCoordinator?.current()?.status !== 'filling') autofillCoordinator?.cancel()
  })
  window.on('closed', () => {
    if (autofillWindow === window) autofillWindow = null
  })
  if (!app.isPackaged && process.env['ELECTRON_RENDERER_URL']) {
    const url = new URL(process.env['ELECTRON_RENDERER_URL'])
    url.searchParams.set('mode', 'autofill')
    void window.loadURL(url.toString())
  } else {
    void window.loadFile(join(__dirname, '../renderer/index.html'), {
      query: { mode: 'autofill' }
    })
  }
  autofillWindow = window
  return window
}

async function chooseOpenPath(options: Electron.OpenDialogOptions): Promise<string | null> {
  const result = mainWindow
    ? await dialog.showOpenDialog(mainWindow, options)
    : await dialog.showOpenDialog(options)
  return result.canceled || result.filePaths.length !== 1 ? null : result.filePaths[0]!
}

async function chooseSavePath(options: Electron.SaveDialogOptions): Promise<string | null> {
  const result = mainWindow
    ? await dialog.showSaveDialog(mainWindow, options)
    : await dialog.showSaveDialog(options)
  return result.canceled || !result.filePath ? null : result.filePath
}

const EXPORT_DIALOGS = {
  bwbackup: { title: 'export.encryptedVaultTitle', filter: 'export.nativeBackupFilter' },
  zip: { title: 'export.bitwardenZipTitle', filter: 'export.bitwardenZipFilter' },
  csv: { title: 'export.bitwardenCsvTitle', filter: 'export.bitwardenCsvFilter' },
  json: { title: 'export.encryptedVaultTitle', filter: 'export.bitwardenJsonFilter' }
} as const satisfies Record<string, { title: MainMessageId; filter: MainMessageId }>
const EXPORT_DIALOG_EXTENSIONS = Object.keys(EXPORT_DIALOGS) as (keyof typeof EXPORT_DIALOGS)[]

const sensitiveClipboard = new SensitiveClipboard(clipboard)
const focusTouchIdUnlockControllers = new WeakMap<BrowserWindow, FocusTouchIdUnlockController>()
// `app.isActive()` exists only on macOS; elsewhere a focused window already means the app is active.
const isAppActive = (): boolean => process.platform !== 'darwin' || app.isActive()

async function openAllowedExternalUrl(value: string): Promise<void> {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return
  await shell.openExternal(url.toString())
}

function notifyVaultLocked(): void {
  sensitiveClipboard.clearIfOwned()
  // The window is closing with the app; a reload would only race the IPC handler teardown.
  if (shutdownPending || shutdownComplete) return
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  window.webContents.send(IPC_EVENTS.vaultLocked)
  setTimeout(() => {
    if (!window.isDestroyed()) window.webContents.reload()
  }, 0)
}

function notifyVaultUnlocked(): void {
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  window.webContents.send(IPC_EVENTS.vaultUnlocked)
}

function notifySyncChanged(status: SyncStatus): void {
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  window.webContents.send(IPC_EVENTS.syncChanged, status)
}

function notifyVaultChanged(): void {
  refreshSshAgentAfterVaultChange()
  credentialIdentitySync?.schedule()
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  window.webContents.send(IPC_EVENTS.vaultChanged)
}

function notifyExternalVaultChanged(): void {
  passkeyCeremonyService?.onVaultMutation()
  notifyVaultChanged()
}

function refreshServerNotifications(): void {
  void serverNotifications?.refresh().catch(() => undefined)
}

function stopServerNotifications(): Promise<void> {
  return serverNotifications?.stop().catch(() => undefined) ?? Promise.resolve()
}

function handleSyncChanged(status: SyncStatus): void {
  autoSync?.updateStatus(status)
  notifySyncChanged(status)
  if (status.state === 'ready' || status.state === 'error') refreshServerNotifications()
  if (status.state === 'ready') {
    credentialIdentitySync?.schedule()
    void settings?.refreshVaultTimeoutPolicyConstraint().catch(() => undefined)
  } else if (status.state === 'locked' || status.state === 'unconfigured') {
    autoSync?.cancel()
    void stopServerNotifications()
  }
}

async function handleRemoteSyncLogout(): Promise<void> {
  cancelAccountWebAuthnCeremony()
  autoSync?.cancel()
  const currentVault = vault
  if (!currentVault) return
  try {
    handleSyncChanged(await currentVault.remoteLogoutSync())
  } catch {
    const status = await currentVault.syncStatus().catch(() => null)
    if (status) handleSyncChanged(status)
  }
}

async function handleAuthRequestNotification(
  notification: BitwardenAuthRequestNotification
): Promise<void> {
  const currentVault = vault
  if (!currentVault) return
  const prompt = await currentVault.prepareLoginApproval(notification.id).catch(() => null)
  if (!prompt) return
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  window.webContents.send(IPC_EVENTS.loginApprovalRequested, prompt)
  if (window.isVisible() && window.isFocused()) return
  if (!Notification.isSupported()) return
  const systemNotification = new Notification({
    title: translateMain('authRequest.title'),
    body: translateMain('authRequest.body')
  })
  systemNotification.once('click', focusMainWindow)
  systemNotification.show()
}

async function unlockSyncWithLocalPassword(masterPassword: string): Promise<void> {
  if (!vault) return
  const status = await vault.unlockSyncWithLocalPassword(masterPassword)
  passkeyCeremonyService?.onVaultMutation()
  handleSyncChanged(status)
  // Opening the vault is the first safe point at which startup can pull remote changes.
  if (status.state === 'ready' || status.state === 'error') autoSync?.requestImmediate()
}

/**
 * Finishes unlock-only integrations without extending the renderer's local-vault unlock IPC.
 * A lock invalidates the continuation before it can republish SSH Agent state or lifecycle work.
 */
function continueAfterVaultUnlock(masterPassword?: string): void {
  const lockGeneration = vaultLockGeneration
  void (async () => {
    if (masterPassword !== undefined) {
      await unlockSyncWithLocalPassword(masterPassword).catch(() => undefined)
    }
    if (lockGeneration !== vaultLockGeneration) return
    credentialIdentitySync?.schedule()
    await refreshSshAgentAfterUnlock().catch(() => undefined)
    if (lockGeneration !== vaultLockGeneration) return
    scheduleSshAgentLifecycle()
  })().catch(() => undefined)
}

/** Operations waiting on the user or the unlocked vault; neither a lock nor quit may leave them open. */
function cancelInteractiveOperations(): void {
  autofillCoordinator?.cancel()
  credentialProviderServer?.onVaultLocked()
  cancelAccountWebAuthnCeremony()
  passkeyCeremonyService?.onLocked()
  passkeyRendererBridge?.cancelAll()
  sshAgentBridge?.cancelAll()
  repromptAuthorizations?.clear()
}

async function beforeVaultLock(): Promise<void> {
  vaultLockGeneration += 1
  vaultTimeoutCoordinator?.cancel()
  cancelInteractiveOperations()
  autoSync?.cancel()
  await stopServerNotifications()
  await portability?.disposeNativeRestoreSession()
  sshKeyImportSessions?.clearAll()
  sshAgentCoordinator?.onLocked()
  publishSshAgentStatus()
}

/** Tears down every integration and locks the vault without touching the renderer. */
async function lockVaultSession(): Promise<boolean> {
  try {
    if (!vault) return false
    await beforeVaultLock()
    await vault.lock()
    // Requests accepted while the lock barrier ran must not outlive it either.
    credentialProviderServer?.onVaultLocked()
    return true
  } finally {
    // Activity can arrive while asynchronous teardown runs; never leave that timer armed.
    vaultTimeoutCoordinator?.cancel()
  }
}

async function lockVault(): Promise<void> {
  if (await lockVaultSession()) notifyVaultLocked()
}

async function lockVaultForInactivity(): Promise<void> {
  const currentVault = vault
  if (!currentVault) return
  let unlocked = false
  try {
    unlocked = (await currentVault.status()).state === 'unlocked'
  } catch {
    // If the authoritative state cannot be read, force the same fail-closed lock barrier.
    await lockVaultFailClosed()
    return
  }
  if (!unlocked) {
    vaultTimeoutCoordinator?.cancel()
    return
  }
  await lockVaultFailClosed()
  const window = mainWindow
  if (!window || window.isDestroyed()) return
  // This only offers Touch ID after the fail-closed lock; it cannot affect the locked state.
  await focusTouchIdUnlockControllers
    .get(window)
    ?.lockedWhileFocused()
    .catch(() => undefined)
}

async function lockVaultFailClosed(): Promise<void> {
  await lockVault().catch(() => {
    vault?.dispose()
    notifyVaultLocked()
  })
}

function requestSystemLock(): void {
  void lockVaultFailClosed()
}

function requestMenuLock(): void {
  const window = mainWindow
  if (
    rendererHandlesLockRequests &&
    window &&
    !window.isDestroyed() &&
    !window.webContents.isDestroyed()
  ) {
    window.webContents.send(IPC_EVENTS.vaultLockRequested)
    return
  }
  requestSystemLock()
}

function installCurrentApplicationMenu(): void {
  installApplicationMenu({
    isMac: process.platform === 'darwin',
    onLockVault: requestMenuLock
  })
}

function createWindow(): BrowserWindow {
  const isMac = process.platform === 'darwin'
  const window = new BrowserWindow({
    width: 1100,
    height: 760,
    minHeight: 600,
    minWidth: 800,
    // Development must stay visible even when Windows never emits ready-to-show. Production
    // remains hidden until the renderer is ready to avoid a white startup flash.
    show: !app.isPackaged,
    autoHideMenuBar: isMac,
    ...(!isMac ? { icon } : {}),
    webPreferences: rendererWebPreferences,
    ...windowChromeOptions(process.platform)
  })
  if (!isMac) window.setMenuBarVisibility(false)

  // WDA_EXCLUDEFROMCAPTURE can make a window disappear entirely in captured or virtualized
  // Windows development sessions. Keep the production protection while leaving dev inspectable.
  window.setContentProtection(app.isPackaged && contentProtectionEnabled)
  sshAgentBridge?.attachWindow(window)
  passkeyRendererBridge?.attachWindow(window)
  window.webContents.on('did-start-loading', () => {
    rendererHandlesLockRequests = false
  })
  const showWhenLoaded = (): void => {
    if (!window.isDestroyed() && !window.isVisible()) window.show()
  }
  window.on('ready-to-show', showWhenLoaded)
  // ready-to-show is not guaranteed to fire on every Windows graphics configuration. The
  // renderer completing its main-frame load is a safe fallback that prevents a healthy dev
  // window from remaining permanently hidden behind its taskbar icon.
  window.webContents.on('did-finish-load', showWhenLoaded)
  window.on('close', requestSystemLock)
  window.on('closed', () => {
    // The connector deliberately has no relationship with the primary renderer. If its owner
    // window goes away, abort the native ceremony rather than leaving an orphaned prompt alive.
    cancelAccountWebAuthnCeremony()
    focusTouchIdUnlockControllers.delete(window)
    if (mainWindow === window) mainWindow = null
  })
  window.webContents.on('will-navigate', (event) => event.preventDefault())
  window.webContents.on('will-attach-webview', (event) => event.preventDefault())
  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))

  const focusTouchIdUnlock = new FocusTouchIdUnlockController({
    isActive: isAppActive,
    isFocused: () => window.isFocused(),
    isDestroyed: () => window.isDestroyed(),
    lockGeneration: () => vaultLockGeneration,
    vaultStatus: async () => vault?.status() ?? { state: 'uninitialized' },
    settings: async () => {
      if (!settings) throw new Error('Settings service unavailable')
      return settings.get()
    },
    unlock: async () => {
      if (!settings) throw new Error('Settings service unavailable')
      return settings.unlockTouchId('automatic')
    },
    lock: lockVaultFailClosed,
    notifyUnlocked: notifyVaultUnlocked
  })
  focusTouchIdUnlockControllers.set(window, focusTouchIdUnlock)
  appUpdater?.attachWindow(window)
  window.on('focus', () => void focusTouchIdUnlock.focus())
  window.on('blur', () => focusTouchIdUnlock.blur())

  if (!app.isPackaged && process.env['ELECTRON_RENDERER_URL']) {
    void window.loadURL(process.env['ELECTRON_RENDERER_URL'])
  } else {
    void window.loadFile(join(__dirname, '../renderer/index.html'))
  }

  return window
}

if (hasSingleInstanceLock)
  app.whenReady().then(async () => {
    initializeMainI18n(app.getLocale())
    if (process.platform === 'win32') {
      // Windows only shows development notifications when the AUMID is the Electron executable.
      app.setAppUserModelId(app.isPackaged ? 'com.bearwarden.app' : process.execPath)
    }
    if (process.platform === 'darwin' && !app.isPackaged) app.dock?.setIcon(icon)
    session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => {
      callback(false)
    })
    session.defaultSession.setPermissionCheckHandler(() => false)

    const userDataDirectory = app.getPath('userData')
    const accountRegistryStore = new AccountRegistryStore(userDataDirectory)
    const accountRemovalJournal = new AccountRemovalJournal(userDataDirectory)
    let accountRemovalCleanupPending = false
    try {
      await accountRemovalJournal.recover({
        loadAuthoritativeRegistry: () => accountRegistryStore.loadPrimary(),
        checkpointRegistry: async (registry) => {
          await accountRegistryStore.checkpoint(registry, registry.revision)
        }
      })
    } catch {
      // An inactive account cleanup must not make the active vault unavailable. Preserve the
      // journal and expose a renderer-safe pending flag so the user is not told cleanup finished.
      accountRemovalCleanupPending = true
    }
    const activeStorage = await bootstrapAccountStorage(userDataDirectory, {
      registryStore: accountRegistryStore
    })
    const store = new EncryptedVaultStore<unknown>(activeStorage.paths.vaultPath, {
      ...(activeStorage.mode === 'account'
        ? {
            afterAtomicCommit: () =>
              clearPendingInitializationMarker(activeStorage.paths.initializationMarkerPath)
          }
        : {})
    })
    const attachmentFiles = new VaultAttachmentFileService({
      chooseOpenFile: async () => {
        const options = {
          title: translateMain('attachment.uploadTitle'),
          buttonLabel: translateMain('attachment.select'),
          filters: [{ name: translateMain('attachment.allFiles'), extensions: ['*'] }],
          // Preserve macOS aliases so the main-only lstat boundary can reject
          // them instead of silently accepting the resolved target.
          properties: ['openFile' as const, 'noResolveAliases' as const]
        }
        return chooseOpenPath(options)
      },
      chooseCardCoverFile: async () => {
        const options = {
          title: translateMain('attachment.uploadCardCoverTitle'),
          buttonLabel: translateMain('attachment.select'),
          filters: [
            {
              name: translateMain('attachment.cardCoverImages'),
              extensions: ['jpg', 'jpeg', 'png', 'webp']
            }
          ],
          // Preserve macOS aliases so the main-only lstat boundary can reject
          // them instead of silently accepting the resolved target.
          properties: ['openFile' as const, 'noResolveAliases' as const]
        }
        return chooseOpenPath(options)
      },
      chooseSavePath: async (defaultName) => {
        const options = {
          title: translateMain('attachment.downloadTitle'),
          defaultPath: defaultName,
          buttonLabel: translateMain('attachment.save'),
          filters: [{ name: translateMain('attachment.allFiles'), extensions: ['*'] }],
          properties: ['showOverwriteConfirmation' as const]
        }
        return chooseSavePath(options)
      }
    })

    // This controller owns its private IPC endpoints and native connector windows. Construct it
    // before the sync service can request provider-7 WebAuthn, but never route ceremony data via
    // the primary renderer. A construction failure must not prevent use of the local vault: the
    // stable requester below rejects and VaultService maps it to its generic sync failure.
    let capturedAccountWebAuthnController: AccountWebAuthnWindowController | null = null
    try {
      capturedAccountWebAuthnController = new AccountWebAuthnWindowController()
      accountWebAuthnController = capturedAccountWebAuthnController
    } catch {
      // Keep the local vault usable without exposing native WebAuthn initialization details.
    }
    let capturedAccountWebAuthnRegistrationController: AccountWebAuthnRegistrationWindowController | null =
      null
    try {
      capturedAccountWebAuthnRegistrationController =
        new AccountWebAuthnRegistrationWindowController()
      accountWebAuthnRegistrationController = capturedAccountWebAuthnRegistrationController
    } catch {
      // Registration is optional; a connector failure must not block the local vault.
    }
    const activeVault = new VaultService(
      store,
      {
        copyText: (text) => sensitiveClipboard.write(text),
        copySensitiveText: (text, maxLifetimeSeconds) =>
          sensitiveClipboard.write(text, maxLifetimeSeconds),
        openExternal: openAllowedExternalUrl,
        itemUsageRecorded: () => {
          const window = mainWindow
          if (window && !window.isDestroyed())
            sendIpcEvent(window.webContents, 'vault:items-changed')
        }
      },
      {
        createSyncClient: (sync) =>
          new BitwardenDirectClient({
            serverUrl: sync.serverUrl,
            email: sync.email,
            clientVersion: app.getVersion(),
            state: sync.state
          }),
        attachmentFiles,
        imageCache: new EncryptedImageCache(
          join(dirname(activeStorage.paths.vaultPath), 'image-cache')
        ),
        requestAccountWebAuthnAssertion: ({ webVaultUrl, challenge, signal }) => {
          const controller = capturedAccountWebAuthnController
          if (!controller) return Promise.reject(new Error('ACCOUNT_WEBAUTHN_UNAVAILABLE'))
          return controller.run({ webVaultUrl, challenge, signal })
        },
        requestAccountWebAuthnRegistration: ({ webVaultUrl, challenge, signal }) => {
          const controller = capturedAccountWebAuthnRegistrationController
          if (!controller) {
            return Promise.reject(new Error('ACCOUNT_WEBAUTHN_REGISTRATION_UNAVAILABLE'))
          }
          return controller.run({ webVaultUrl, challenge, signal })
        }
      }
    )
    vault = activeVault
    const accountSwitchService =
      activeStorage.mode === 'account'
        ? new AccountSwitchService(userDataDirectory, {
            registryStore: accountRegistryStore,
            removalJournal: accountRemovalJournal,
            initialCleanupPending: accountRemovalCleanupPending,
            // The relaunch that follows replaces the renderer, so it is not reloaded here.
            beforeActivation: async () => {
              await lockVaultSession()
              // The next account's vault must not inherit this account's AutoFill suggestions.
              await credentialIdentitySync?.clear()
            },
            afterCommitRelaunch: () => {
              app.relaunch()
              app.quit()
            }
          })
        : undefined
    repromptAuthorizations = new RepromptAuthorizationStore()
    sshAgentBridge = new SshAgentRendererBridge({
      getMainWindow: () => mainWindow,
      focusWindow: () => focusMainWindow()
    })
    sshAgentCoordinator = new SshAgentCoordinator({
      vault,
      waitForUnlock: (signal) => sshAgentBridge?.waitForUnlock(signal) ?? Promise.resolve(false),
      focusWindow: focusMainWindow,
      getSettings: () => ({ sshAgentPromptBehavior }),
      requestRendererApproval: (request, signal) => {
        const bridge = sshAgentBridge
        if (!bridge) return Promise.reject(new Error('SSH_AGENT_BRIDGE_UNAVAILABLE'))
        return bridge.requestApproval(request, signal)
      },
      validateAuthorizationToken: (token, itemId, generation) => {
        const window = mainWindow
        return Boolean(
          repromptAuthorizations &&
          window &&
          !window.isDestroyed() &&
          !window.webContents.isDestroyed() &&
          repromptAuthorizations.validate(token, window.webContents.id, itemId, generation)
        )
      }
    })
    sshAgentServer = new SshAgentServer({
      provider: {
        listIdentities: async (request) => {
          if (!sshAgentEnabled) return []
          const identities = await sshAgentCoordinator!.provider.listIdentities(request)
          return sshAgentEnabled ? identities : []
        },
        sign: async (request) => {
          if (!sshAgentEnabled) return undefined
          const signature = await sshAgentCoordinator!.provider.sign(request)
          return sshAgentEnabled ? signature : undefined
        }
      },
      approvalHandler: {
        approveSign: async (request) => {
          if (!sshAgentEnabled) return false
          const approved = await sshAgentCoordinator!.approvalHandler.approveSign(request)
          return sshAgentEnabled && approved
        }
      },
      onRuntimeError: (error) => {
        sshAgentLifecycleEpoch += 1
        sshAgentLifecycleState = 'error'
        sshAgentLastError = sshAgentErrorCode(error, 'start')
        publishSshAgentStatus()
        // The server also schedules fail-closed teardown. This queued stop lets status publish
        // again after the endpoint and connection set have actually been released.
        void sshAgentServer
          ?.stop()
          .catch(() => undefined)
          .finally(() => publishSshAgentStatus())
      }
    })
    portability = new VaultPortabilityService(vault, {
      chooseExportPath: async (defaultName) => {
        const extension =
          EXPORT_DIALOG_EXTENSIONS.find((candidate) => defaultName.endsWith(`.${candidate}`)) ??
          'json'
        const dialog = EXPORT_DIALOGS[extension]
        const options = {
          title: translateMain(dialog.title),
          defaultPath: defaultName,
          buttonLabel: translateMain('export.button'),
          filters: [{ name: translateMain(dialog.filter), extensions: [extension] }],
          properties: ['showOverwriteConfirmation' as const]
        }
        return chooseSavePath(options)
      },
      chooseImportPath: async (format) => {
        const native = format === 'bearwarden-native'
        const keepass = format === 'keepass-xml'
        const options = {
          title: native
            ? translateMain('import.nativeBackupTitle')
            : keepass
              ? translateMain('import.keepassTitle')
              : translateMain('import.passwordDataTitle'),
          buttonLabel: translateMain('import.button'),
          filters: native
            ? [
                {
                  name: translateMain('export.nativeBackupFilter'),
                  extensions: ['bwbackup']
                }
              ]
            : keepass
              ? [{ name: translateMain('import.keepassFilter'), extensions: ['xml'] }]
              : [
                  { name: translateMain('export.bitwardenJsonFilter'), extensions: ['json'] },
                  { name: translateMain('import.passwordCsvFilter'), extensions: ['csv'] }
                ],
          properties: ['openFile' as const]
        }
        return chooseOpenPath(options)
      }
    })
    autoSync = new AutoSyncCoordinator({
      vault,
      onSyncChanged: handleSyncChanged,
      onVaultChanged: notifyExternalVaultChanged
    })
    serverNotifications = new BitwardenNotificationCoordinator({
      source: vault,
      onSyncRequested: () => autoSync?.requestImmediate(),
      onAuthRequest: handleAuthRequestNotification,
      onRemoteLogout: handleRemoteSyncLogout
    })
    twoFactorDirectory = new TwoFactorDirectoryCache(
      join(app.getPath('userData'), 'cache', '2fa-directory-totp-v4.json'),
      { openExternal: (url) => shell.openExternal(url) }
    )

    vaultTimeoutCoordinator = new VaultTimeoutCoordinator(
      { lockVault: lockVaultForInactivity },
      { getSystemIdleTime: () => powerMonitor.getSystemIdleTime() }
    )

    settings = new AppSettingsService(
      activeStorage.paths.settingsPath,
      activeStorage.paths.touchIdPath,
      {
        applyContentProtection: (enabled) => {
          contentProtectionEnabled = enabled
          if (mainWindow && !mainWindow.isDestroyed()) {
            mainWindow.setContentProtection(app.isPackaged && enabled)
          }
        },
        applyClipboardTimeout: (seconds) => sensitiveClipboard.setClearDelay(seconds),
        applyAutofillSettings,
        applyLanguage: (language) => {
          initializeMainI18nFromPreference(language, app.getLocale())
          if (mainInitializationComplete) installCurrentApplicationMenu()
        },
        applyTheme: (theme) => {
          nativeTheme.themeSource = theme
        },
        applySshAgentSettings,
        getStartAtLoginStatus: () => {
          if (!startAtLoginAvailable)
            return { available: false, enabled: false, needsApproval: false }
          try {
            const loginItem = app.getLoginItemSettings()
            return {
              available: true,
              enabled: loginItem.openAtLogin,
              needsApproval: loginItem.status === 'requires-approval'
            }
          } catch {
            return { available: false, enabled: false, needsApproval: false }
          }
        },
        setStartAtLogin: (enabled) => {
          if (!startAtLoginAvailable) return false
          try {
            app.setLoginItemSettings({ openAtLogin: enabled })
            return app.getLoginItemSettings().openAtLogin === enabled
          } catch {
            return false
          }
        },
        exportUnlockMaterial: (masterPassword) => {
          if (!vault) return Promise.reject(new Error('Vault service unavailable'))
          return vault.exportTouchIdUnlockMaterial(masterPassword)
        },
        unlockVaultWithKeyMaterial: async (material) => {
          if (!vault) throw new Error('Vault service unavailable')
          const status = await vault.unlockWithTouchIdMaterial(material)
          // The capsule restored the sync account key, so sync proceeds without the password.
          autoSync?.requestImmediate()
          continueAfterVaultUnlock()
          return status
        },
        unlockVault: async (masterPassword) => {
          if (!vault) throw new Error('Vault service unavailable')
          const status = await vault.unlock(masterPassword)
          continueAfterVaultUnlock(masterPassword)
          return status
        },
        constrainVaultTimeoutPolicy: async (policy) =>
          vault ? vault.constrainVaultTimeoutPolicy(policy) : policy
      },
      vaultTimeoutCoordinator
    )
    await settings.initialize()

    passkeyRendererBridge = new PasskeyRendererBridge({
      getMainWindow: () => mainWindow,
      focusWindow: () => focusMainWindow(),
      getVerificationMethods: async () => {
        const current = await settings?.get().catch(() => undefined)
        return current?.touchIdAvailable && current.touchIdEnabled
          ? ['touch-id', 'master-password']
          : ['master-password']
      },
      verifyMasterPassword: (requestId, selectedChoiceId, masterPassword, signal) => {
        const service = passkeyCeremonyService
        if (!service) return Promise.reject(new Error('PASSKEY_SERVICE_UNAVAILABLE'))
        return service.verifyMasterPassword(requestId, selectedChoiceId, masterPassword, signal)
      }
    })
    const ceremony = new PasskeyCeremonyService({
      vault,
      rendererBridge: passkeyRendererBridge,
      settings,
      // The approval dialog stays open as long as the AutoFill extension waits for it.
      requestTimeoutMs: PASSKEY_PROVIDER_REQUEST_TIMEOUT_MS,
      touchIdVerificationAvailable: async () => {
        const current = await settings?.get().catch(() => undefined)
        return Boolean(current?.touchIdAvailable && current.touchIdEnabled)
      },
      // Also schedules the identity store rebuild, so a new passkey appears in system suggestions.
      onVaultMutation: () => {
        autoSync?.requestImmediate()
        notifyVaultChanged()
      }
    })
    passkeyCeremonyService = ceremony

    if (process.platform === 'darwin') {
      const adapter = new MacOSAutofillAdapter()
      autofillAdapter = adapter
      autofillCoordinator = new AutofillCoordinator({
        vault,
        platform: adapter,
        publish: (prompt) => {
          const window = autofillWindow
          if (!window || window.isDestroyed() || window.webContents.isDestroyed()) return
          sendIpcEvent(window.webContents, 'autofill:prompt-changed', prompt)
        },
        showPicker: showAutofillWindow,
        hidePicker: hideAutofillWindow,
        openMain: () => focusMainWindow()
      })
      const trustedAutofillSender = (event: Electron.IpcMainInvokeEvent): boolean =>
        isTrustedVaultSender(event, autofillWindow)
      handleIpc('autofill:current', (event, input) => {
        if (!trustedAutofillSender(event) || input !== undefined) return null
        return autofillCoordinator?.current() ?? null
      })
      handleIpc('autofill:select', async (event, input) => {
        if (!trustedAutofillSender(event) || !input || typeof input !== 'object') return
        const value = input as Record<string, unknown>
        if (
          Object.keys(value).length !== 2 ||
          typeof value.requestId !== 'string' ||
          typeof value.itemId !== 'string'
        ) {
          return
        }
        await autofillCoordinator?.select({ requestId: value.requestId, itemId: value.itemId })
      })
      handleIpc('autofill:cancel', (event, input) => {
        if (!trustedAutofillSender(event) || !input || typeof input !== 'object') return
        const value = input as Record<string, unknown>
        if (Object.keys(value).length !== 1 || typeof value.requestId !== 'string') return
        autofillCoordinator?.cancel(value.requestId)
      })
      handleIpc('autofill:open-main', (event, input) => {
        if (!trustedAutofillSender(event) || !input || typeof input !== 'object') return
        const value = input as Record<string, unknown>
        if (Object.keys(value).length !== 1 || typeof value.requestId !== 'string') return
        autofillCoordinator?.openMain(value.requestId)
      })
    }

    const credentialProviderNative = loadCredentialProviderNative({
      platform: process.platform,
      isPackaged: app.isPackaged,
      resourcesPath: process.resourcesPath
    })
    if (credentialProviderNative) {
      credentialIdentitySync = new CredentialIdentitySync({
        native: credentialProviderNative,
        vault
      })
      credentialProviderServer = new CredentialProviderServer({
        socketPath: credentialProviderSocketPath(),
        vault: {
          discoverAutofillCandidates: (targetUrl) =>
            activeVault.discoverAutofillCandidates(targetUrl),
          performAutofill: async (request, validateAuthorization, consume) => {
            await activeVault.performAutofill(request, validateAuthorization, consume)
            // A fill bumps usageCount, which ranks the system suggestions.
            credentialIdentitySync?.schedule()
          }
        },
        passkeys: {
          register: (request) => ceremony.register(request),
          assert: (request) => ceremony.assert(request)
        },
        verifyPeer: (fd) =>
          credentialProviderNative.verifyPeer(fd, CREDENTIAL_PROVIDER_PEER_REQUIREMENT),
        focusMainWindowForUnlock: showOrCreateMainWindow
      })
      void credentialProviderServer.start().catch(() => {
        console.error('[credential-provider] socket server failed to start')
      })
    }

    const trustedAutofillPermissionSender = (event: Electron.IpcMainInvokeEvent): boolean => {
      const window = mainWindow
      return Boolean(
        isTrustedVaultSender(event, window) &&
        window?.isVisible() &&
        window.isFocused() &&
        isAppActive()
      )
    }
    const unavailableAutofillStatus: AutofillFeatureStatus = {
      available: false,
      enabled: false,
      shortcutRegistered: false,
      accessibilityTrusted: false
    }
    handleIpc('autofill:status', (event, input) =>
      isTrustedVaultSender(event, mainWindow) && input === undefined
        ? getAutofillFeatureStatus(false)
        : unavailableAutofillStatus
    )
    handleIpc('autofill:request-accessibility', (event, input) => {
      if (
        !trustedAutofillPermissionSender(event) ||
        input !== undefined ||
        !autofillShortcutRegistration.enabled
      ) {
        return unavailableAutofillStatus
      }
      return getAutofillFeatureStatus(true)
    })

    sshKeyImportSessions = new SshKeyImportSessionStore({
      readClipboard: () => clipboard.readText()
    })

    disposeVaultIpc = registerVaultIpc({
      vault,
      portability,
      settings,
      ...(accountSwitchService ? { accountSwitchService } : {}),
      getMainWindow: () => mainWindow,
      sshKeyImportSessions,
      repromptAuthorizations,
      twoFactorDirectory,
      errorLog,
      afterSetup: async () => {
        passkeyCeremonyService?.onVaultMutation()
        credentialIdentitySync?.schedule()
        await refreshSshAgentAfterUnlock().catch(() => undefined)
        scheduleSshAgentLifecycle()
      },
      lockVault: async () => {
        await lockVaultFailClosed()
        return (await vault?.status()) ?? { state: 'uninitialized' }
      },
      afterUnlock: (masterPassword) => {
        continueAfterVaultUnlock(masterPassword)
        void settings?.migrateLegacyTouchId(masterPassword).catch(() => undefined)
      },
      afterPinUnlock: () => {
        autoSync?.requestImmediate()
        continueAfterVaultUnlock()
      },
      afterMasterPasswordChanged: (status) => {
        passkeyCeremonyService?.onVaultMutation()
        handleSyncChanged(status)
        notifyVaultChanged()
      },
      afterMutation: () => {
        passkeyCeremonyService?.onVaultMutation()
        credentialIdentitySync?.schedule()
        autoSync?.requestImmediate()
        refreshSshAgentAfterVaultChange()
      },
      beforeSyncReconfigure: async () => {
        cancelAccountWebAuthnCeremony()
        autoSync?.cancel()
        await stopServerNotifications()
      },
      afterSyncChanged: (status) => {
        passkeyCeremonyService?.onVaultMutation()
        handleSyncChanged(status)
        refreshSshAgentAfterVaultChange()
      }
    })
    disposeApplicationMenuIpc = registerApplicationMenuIpc({
      getMainWindow: () => mainWindow
    })
    onIpcSend('vault:lock-request-ready', (event, ready) => {
      if (!isTrustedVaultSender(event, mainWindow) || typeof ready !== 'boolean') return
      rendererHandlesLockRequests = ready
    })

    powerMonitor.on('lock-screen', () => {
      cancelAccountWebAuthnCeremony()
      if (settings?.shouldLockOnScreenLock()) requestSystemLock()
    })
    powerMonitor.on('suspend', () => {
      cancelAccountWebAuthnCeremony()
      void stopServerNotifications()
      if (settings?.shouldLockOnSuspend()) requestSystemLock()
    })
    powerMonitor.on('resume', () => {
      vaultTimeoutCoordinator?.resume()
      refreshServerNotifications()
      autoSync?.requestImmediate()
    })

    appUpdater = new AppUpdaterController()
    disposeSyncDiagnosticClipboard = registerSyncDiagnosticClipboard({
      getMainWindow: () => mainWindow,
      appVersion: app.getVersion()
    })
    mainWindow = createWindow()
    mainInitializationComplete = true
    if (pendingMainWindowRequest) {
      pendingMainWindowRequest = false
      focusMainWindow()
    }
    installCurrentApplicationMenu()
    if (process.platform !== 'darwin') mainWindow.setMenuBarVisibility(false)

    app.on('activate', () => {
      showOrCreateMainWindow()
      autoSync?.requestImmediate()
    })
  })

function disposeServices(): void {
  if (servicesDisposed) return
  servicesDisposed = true
  sensitiveClipboard.clearIfOwned()
  disposeVaultIpc?.()
  disposeVaultIpc = null
  disposeApplicationMenuIpc?.()
  disposeApplicationMenuIpc = null
  autofillShortcutRegistration.dispose()
  autofillCoordinator?.dispose()
  autofillCoordinator = null
  credentialIdentitySync?.dispose()
  credentialIdentitySync = null
  autofillAdapter = null
  const quickWindow = autofillWindow
  autofillWindow = null
  if (quickWindow && !quickWindow.isDestroyed()) quickWindow.destroy()
  sshKeyImportSessions?.clearAll()
  void serverNotifications?.dispose().catch(() => undefined)
  serverNotifications = null
  autoSync?.dispose()
  void portability?.disposeNativeRestoreSession()
  portability = null
  passkeyCeremonyService?.dispose()
  passkeyRendererBridge?.dispose()
  const controller = accountWebAuthnController
  accountWebAuthnController = null
  controller?.dispose()
  const registrationController = accountWebAuthnRegistrationController
  accountWebAuthnRegistrationController = null
  registrationController?.dispose()
  twoFactorDirectory?.dispose()
  twoFactorDirectory = null
  vaultTimeoutCoordinator?.dispose()
  vaultTimeoutCoordinator = null
  vault?.dispose()
  settings?.dispose()
  appUpdater?.dispose()
  appUpdater = null
  disposeSyncDiagnosticClipboard?.()
  disposeSyncDiagnosticClipboard = null
}

async function waitForShutdownTasks(tasks: Array<() => void | Promise<unknown>>): Promise<void> {
  let deadline: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      Promise.allSettled(tasks.map((task) => Promise.resolve().then(task))).then(() => undefined),
      new Promise<void>((resolve) => {
        deadline = setTimeout(resolve, SHUTDOWN_GRACE_PERIOD_MS)
      })
    ])
  } finally {
    if (deadline) clearTimeout(deadline)
  }
}

function finishShutdown(): void {
  try {
    sshAgentBridge?.dispose()
    disposeServices()
  } catch {
    // Teardown is best-effort once the deadline has elapsed; never trap the process in before-quit.
  } finally {
    shutdownComplete = true
    // The shutdown tasks can settle within the microtask checkpoint of the very before-quit
    // dispatch that started them. Quitting re-entrantly there lets the outer, prevented quit clear
    // Electron's quitting flag afterwards, so the windows close but the process never exits.
    setImmediate(() => app.quit())
    setTimeout(() => {
      console.error(
        `Quit did not finish after services were disposed; forcing exit with ${BrowserWindow.getAllWindows().length} open window(s)`
      )
      app.exit(0)
    }, SHUTDOWN_EXIT_DEADLINE_MS)
  }
}

app.on('before-quit', (event) => {
  if (shutdownComplete) {
    disposeServices()
    return
  }
  event.preventDefault()
  if (shutdownPending) return

  try {
    sshAgentEnabled = false
    sshAgentLifecycleEpoch += 1
    cancelInteractiveOperations()
    sshAgentCoordinator?.reset()
  } catch {
    // Continue into the bounded shutdown even if a best-effort cancellation hook fails.
  }
  const agentServer = sshAgentServer
  const providerServer = credentialProviderServer
  const notifications = serverNotifications
  const restoreService = portability
  sshAgentServer = null
  credentialProviderServer = null
  serverNotifications = null
  portability = null
  shutdownPending = waitForShutdownTasks([
    () => agentServer?.stop(),
    () => providerServer?.dispose(),
    () => notifications?.dispose(),
    () => restoreService?.disposeNativeRestoreSession()
  ]).then(finishShutdown, finishShutdown)
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})

app.setAboutPanelOptions({
  applicationName: 'BearWarden',
  applicationVersion: app.getVersion()
})
