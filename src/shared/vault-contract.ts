import type { AutofillShortcut } from './autofill-shortcuts'
import type { IpcEventChannel } from './ipc-api'
import type { SelectedItemCopyCommand } from './selected-item-shortcuts'

/** Re-exported for renderer modules that import the API type alongside its DTOs. */
export type { BearWardenAPI } from './ipc-api'

export const MAX_LOCAL_ACCOUNT_NAME_BYTES = 50

/**
 * Event names for main-process senders that still address events by constant. New senders call
 * `sendIpcEvent` with the channel from `IPC_API`, which also checks the payload.
 */
export const IPC_EVENTS = {
  vaultLocked: 'vault:locked',
  vaultLockRequested: 'vault:lock-requested',
  vaultUnlocked: 'vault:unlocked',
  vaultChanged: 'vault:changed',
  syncChanged: 'sync:changed',
  loginApprovalRequested: 'account-security:login-approval-requested',
  applicationMenuCopySelectedItem: 'application-menu:copy-selected-item'
} as const satisfies Record<string, IpcEventChannel>

export const IPC_ERROR_PREFIX = 'BEARWARDEN:'

/** Vaultwarden's profile endpoint enforces this limit as UTF-8 bytes. */
export const MAX_ACCOUNT_PROFILE_NAME_BYTES = 50

export type VaultErrorCode =
  | 'ALREADY_INITIALIZED'
  | 'NOT_INITIALIZED'
  | 'LOCKED'
  | 'INVALID_MASTER_PASSWORD'
  | 'INVALID_PIN'
  | 'PIN_DISABLED'
  | 'RATE_LIMITED'
  | 'REPROMPT_REQUIRED'
  | 'CORRUPT_VAULT'
  | 'NOT_FOUND'
  | 'SEND_PASSWORD_REQUIRED'
  | 'SEND_PASSWORD_INVALID'
  | 'DUPLICATE_NAME'
  | 'INVALID_INPUT'
  | 'POLICY_RESTRICTED'
  | 'ITEM_TYPE_UNSUPPORTED'
  | 'INVALID_URL'
  | 'SYNC_AUTH_REQUIRED'
  | 'SYNC_NEW_DEVICE_REQUIRED'
  | 'SYNC_SSO_REQUIRED'
  | 'SYNC_DUO_FAILED'
  | 'SYNC_DUO_CANCELED'
  | 'SYNC_LOGIN_WITH_DEVICE_DENIED'
  | 'SYNC_LOGIN_WITH_DEVICE_EXPIRED'
  | 'SYNC_LOGIN_WITH_DEVICE_UNSUPPORTED'
  | 'SYNC_LOGIN_WITH_DEVICE_UNKNOWN_DEVICE'
  | 'SYNC_LOGIN_WITH_DEVICE_CANCELED'
  | 'SYNC_KEY_CONNECTOR_UNSUPPORTED'
  | 'SYNC_TRUSTED_DEVICE_UNSUPPORTED'
  | 'SYNC_UNSUPPORTED_ACCOUNT'
  | 'SYNC_NETWORK'
  | 'SYNC_INVALID_RESPONSE'
  | 'SYNC_INVALID_SSH_KEY'
  | 'SYNC_FAILED'
  | 'SYNC_CONFLICT'
  | 'ATTACHMENT_FAILED'
  | 'ATTACHMENT_TOO_LARGE'
  | 'ATTACHMENT_STORAGE_LIMIT'
  | 'ATTACHMENT_REJECTED'
  | 'ATTACHMENT_CANCELED'
  | 'HEALTH_CHECK_FAILED'
  | 'API_KEY_ROTATION_UNKNOWN'
  | 'TWO_FACTOR_MUTATION_UNKNOWN'
  | 'ACCOUNT_PROFILE_STALE'
  | 'ACCOUNT_PROFILE_MUTATION_UNKNOWN'
  | 'SESSION_DEAUTHORIZATION_UNKNOWN'
  | 'TOUCH_ID_UNAVAILABLE'
  | 'TOUCH_ID_FAILED'
  | 'ACCOUNT_LIMIT_REACHED'
  | 'ACCOUNT_NOT_FOUND'
  | 'ACCOUNT_ACTIVE_REMOVAL_FORBIDDEN'
  | 'ACCOUNT_STALE_STATE'
  | 'ACCOUNT_SWITCH_UNAVAILABLE'
  | 'ACCOUNT_SWITCH_IN_PROGRESS'
  | 'ACCOUNT_SWITCH_RESULT_UNKNOWN'
  | 'EXPORT_RESULT_UNKNOWN'
  | 'INTERNAL_ERROR'

export type VaultState = 'uninitialized' | 'locked' | 'unlocked'

export type ApplicationMenuCommand =
  | 'close-window'
  | 'undo'
  | 'redo'
  | 'cut'
  | 'copy'
  | 'paste'
  | 'delete'
  | 'select-all'
  | 'toggle-developer-tools'
  | 'toggle-full-screen'
  | 'minimize-window'
  | 'toggle-maximize-window'
  | `copy-selected-${SelectedItemCopyCommand}`

export interface VaultStatus {
  state: VaultState
}

/** Opaque, renderer-safe account metadata. Encrypted identity metadata stays account-scoped. */
export interface AccountStatusEntry {
  readonly id: string
  readonly active: boolean
  /** One-based position in the user-controlled local account order. */
  readonly slot: number
  /** Optional non-sensitive, device-local display label. */
  readonly displayName?: string
}

export interface AccountStatus {
  /** Non-sensitive CAS token used to reject stale reorder requests. */
  readonly revision: number
  readonly activeAccountId: string
  readonly accounts: readonly AccountStatusEntry[]
  /** A prior local removal remains journaled and will be retried safely. */
  readonly cleanupPending?: true
}

export interface AccountSwitchRequest {
  readonly accountId: string
}

export interface AccountReorderRequest {
  readonly accountIds: readonly string[]
  readonly expectedRevision: number
}

export interface AccountRenameRequest {
  readonly accountId: string
  readonly displayName: string
  readonly expectedRevision: number
}

export interface AccountRemoveRequest {
  readonly accountId: string
  readonly confirm: true
}

export type AccountMutationResult =
  | { readonly kind: 'unchanged'; readonly status: AccountStatus }
  | { readonly kind: 'relaunch-required'; readonly status: AccountStatus }
  | {
      readonly kind: 'updated'
      readonly status: AccountStatus
      /** The registry update committed; encrypted local bytes will be removed on a later retry. */
      readonly cleanupPending?: boolean
    }

export interface InactiveTwoFactorFinding {
  id: string
  name: string
  /** Public 2fa.directory service key; never an original vault hostname. */
  matchedDomain: string
  documentationUrl: string | null
}

export interface InactiveTwoFactorReport {
  analyzedCount: number
  excludedTotpCount: number
  excludedDeletedCount: number
  excludedArchivedCount: number
  findings: readonly InactiveTwoFactorFinding[]
}

export interface InactiveTwoFactorDocumentationRequest {
  matchedDomain: string
}

export interface VaultSetupRequest {
  masterPassword: string
}

export interface VaultUnlockRequest {
  masterPassword: string
}

export interface MasterPasswordChangeRequest {
  currentPassword: string
  newPassword: string
  hint?: string | null
}

export interface MasterPasswordChangeResolutionRequest {
  currentPassword: string
  newPassword: string
}

export type MasterPasswordChangeState =
  | 'idle'
  | 'needs-remote-verification'
  | 'resume-required'
  | 'completed'
  | 'remote-not-changed'
  | 'needs-reconnect'
  | 'indeterminate'

export interface MasterPasswordChangeStatus {
  state: MasterPasswordChangeState
  requiresReconnect: boolean
}

export interface PinUnlockStatus {
  available: boolean
  remainingAttempts: number
}

export interface PinUnlockEnableRequest {
  pin: string
  masterPassword: string
}

export interface PinUnlockRequest {
  pin: string
}

export type VaultExportRequest =
  | {
      /** Proves the currently unlocked vault owner in the main process. */
      masterPassword: string
      /** A portable backup password; it is used only in the main process. */
      password: string
      /** Omitted for the interoperable password-protected Bitwarden JSON default. */
      format?: 'bitwarden-json' | 'bearwarden-native'
    }
  | {
      /** Proves the currently unlocked vault owner in the main process. */
      masterPassword: string
      /** Plaintext Bitwarden exports must not accept a backup password. */
      password?: never
      format: 'bitwarden-csv' | 'bitwarden-zip'
    }

export type VaultImportRequest =
  | {
      /** Proves the currently unlocked vault owner in the main process. */
      masterPassword: string
      /** Required for password-protected Bitwarden JSON; omitted for plaintext JSON/CSV. */
      password?: string
      /** Omitted for backward-compatible portable JSON/CSV imports. */
      format?: 'portable'
    }
  | {
      /** Proves the currently unlocked vault owner in the main process. */
      masterPassword: string
      /** KeePass XML is plaintext and must not accept a backup password. */
      password?: never
      format: 'keepass-xml'
    }

export interface VaultExportResult {
  canceled: boolean
  exportedFolders: number
  exportedItems: number
  skippedTrashItems: number
  /** Present for attachment-bearing exports. */
  attachmentCount?: number
  attachmentBytes?: number
  resumed?: boolean
  /** Present for the intentionally lossy Bitwarden CSV format. */
  skippedUnsupportedItems?: number
  skippedCards?: number
  skippedIdentities?: number
  skippedSshKeys?: number
  skippedBankAccounts?: number
  skippedDriversLicenses?: number
  skippedPassports?: number
  /** Number of Login-attached passkeys that CSV cannot represent. */
  skippedPasskeys?: number
  /** Number of attachment metadata records whose files and metadata CSV cannot carry. */
  skippedAttachments?: number
  /** Number of individual password-history entries CSV cannot carry. */
  skippedPasswordHistoryEntries?: number
  simplifiedUriMatches?: number
  skippedPasswordRevisionDates?: number
  skippedAutofillSettings?: number
  simplifiedCustomFieldTypes?: number
  riskyCustomFields?: number
  emptyCustomFieldNames?: number
  multilineCustomFields?: number
  colonValueCustomFields?: number
  /** The final file was published, but directory metadata durability could not be confirmed. */
  durabilityWarning?: true
}

export interface VaultImportResult {
  canceled: boolean
  importedFolders: number
  importedItems: number
  skippedTrashItems: number
  /** KeePass attachment references whose binary contents are intentionally not imported. */
  skippedAttachments?: number
  /** KeePass historical Entry records intentionally omitted from the active vault. */
  skippedHistoryEntries?: number
  /** KeePass template Entry records intentionally omitted from the active vault. */
  skippedTemplateEntries?: number
}

export interface NativeRestoreSummary {
  phase: 'syncing-items' | 'restoring-attachments' | 'needs-reconciliation' | 'complete'
  totalItems: number
  mappedItems: number
  totalAttachments: number
  uploadedAttachments: number
  needsReconciliationAttachments: number
  totalBytes: number
  completedBytes: number
}

export interface NativeRestorePreviewRequest {
  /** Used only by the main process to open the selected encrypted archive. */
  password: string
}

export type NativeRestorePreviewResult =
  | { canceled: true }
  | {
      canceled: false
      sessionId: string
      expiresAt: number
      createdAt: string
      folderCount: number
      itemCount: number
      attachmentCount: number
      attachmentBytes: number
      resumePhase: NativeRestoreSummary['phase'] | null
    }

export interface NativeRestoreStartRequest {
  sessionId: string
  /** Fresh local owner proof consumed only by the main process. */
  masterPassword: string
}

export interface NativeRestoreSessionRequest {
  sessionId: string
}

export interface NativeRestoreProgress extends NativeRestoreSummary {
  sessionId: string
  state: 'running' | 'partial' | 'conflict' | 'complete'
}

export interface NativeRestoreRunResult {
  state: 'partial' | 'conflict' | 'complete'
  summary: NativeRestoreSummary
}

export interface FolderView {
  id: string
  name: string
  position: number
  createdAt: string
  updatedAt: string
}

export interface FolderCreateRequest {
  name: string
}

export interface FolderUpdateRequest {
  id: string
  name: string
}

export interface FolderReparentRequest {
  id: string
  parentId: string | null
}

export interface FolderDeleteRequest {
  id: string
  /** Item-scoped capabilities for protected items moved out of this folder. */
  authorizationTokens?: Record<string, string>
  /** One capability bound to the exact protected-item set. */
  authorizationToken?: string
}

export interface FolderReorderRequest {
  orderedIds: string[]
}

export type VaultItemType =
  | 'login'
  | 'card'
  | 'identity'
  | 'secureNote'
  | 'sshKey'
  | 'bankAccount'
  | 'driversLicense'
  | 'passport'

/** Matches Bitwarden's CipherRepromptType wire values. */
export type VaultReprompt = 0 | 1

export type VaultCustomFieldType = 'text' | 'hidden' | 'boolean' | 'linked'

export const VAULT_LINKED_FIELD_IDS_BY_TYPE = {
  login: [100, 101],
  card: [300, 301, 302, 303, 304, 305],
  identity: [
    400, 401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413, 414, 415, 416, 417, 418
  ],
  secureNote: [],
  sshKey: [],
  bankAccount: [],
  driversLicense: [],
  passport: []
} as const satisfies Record<VaultItemType, readonly number[]>

/** Decrypted custom field stored only inside the encrypted vault and main process. */
export interface VaultCustomField {
  name: string
  value: string
  type: VaultCustomFieldType
  linkedId: number | null
}

/** Renderer-safe custom field. Hidden values are omitted until explicitly revealed. */
export interface VaultCustomFieldView {
  name: string
  value: string | null
  type: VaultCustomFieldType
  linkedId: number | null
}

/** Original metadata used to reject stale index-based custom-field edits. */
export interface VaultCustomFieldSource {
  index: number
  name: string
  type: VaultCustomFieldType
  linkedId: number | null
}

export interface VaultCustomFieldUpdate {
  /** Null creates a field; otherwise identifies an existing field in the editor snapshot. */
  source: VaultCustomFieldSource | null
  name: string
  type: VaultCustomFieldType
  /** Null preserves an existing hidden value or represents a linked field without a stored value. */
  value: string | null
  linkedId: number | null
}

export interface VaultItemFields {
  username: string
  password: string
  /** Stored encrypted at rest and never returned in LoginView. */
  totp: string
  uri: string | null
  cardholderName: string
  brand: string
  number: string
  expMonth: string
  expYear: string
  code: string
  title: string
  firstName: string
  middleName: string
  lastName: string
  address1: string
  address2: string
  address3: string
  city: string
  state: string
  postalCode: string
  country: string
  company: string
  email: string
  phone: string
  ssn: string
  identityUsername: string
  passportNumber: string
  licenseNumber: string
  privateKey: string
  publicKey: string
  fingerprint: string
  bankName: string
  nameOnAccount: string
  /** Bitwarden BankAccountType wire value, or any unrecognized string from another client. */
  accountType: string
  accountNumber: string
  routingNumber: string
  branchNumber: string
  pin: string
  swiftCode: string
  iban: string
  bankContactPhone: string
  /** Driver's license and passport dates use Bitwarden's `YYYY-MM-DD` string form. */
  dateOfBirth: string
  issuingCountry: string
  issuingState: string
  issueDate: string
  expirationDate: string
  issuingAuthority: string
  licenseClass: string
  surname: string
  givenName: string
  sex: string
  birthPlace: string
  nationality: string
  passportType: string
  nationalIdentificationNumber: string
}

/** Bitwarden URI match detection values. Null inherits the account default. */
export type VaultUriMatch = 0 | 1 | 2 | 3 | 4 | 5

export interface VaultLoginUri {
  uri: string
  match: VaultUriMatch | null
}

/** Decrypted main-process password-history entry. */
export interface VaultPasswordHistoryEntry {
  password: string
  lastUsedDate: string
}

/** Renderer-safe history metadata. Password plaintext is deliberately omitted. */
export interface VaultPasswordHistoryView {
  expectedUpdatedAt: string
  entries: Array<{ lastUsedDate: string }>
}

type VaultItemFieldInput = Partial<VaultItemFields>

export interface LoginCreateRequest extends VaultItemFieldInput {
  /** Omitted by older clients; defaults to login. */
  type?: VaultItemType
  name: string
  notes?: string | null
  folderId?: string | null
  favorite?: boolean
  reprompt?: VaultReprompt
  /** Ordered login URI rows. `uri` remains the primary-row compatibility alias. */
  uris?: VaultLoginUri[]
  customFields?: VaultCustomFieldUpdate[]
}

export interface LoginUpdateRequest extends VaultItemFieldInput, LoginAuthorizationRequest {
  id: string
  /** Optional optimistic-concurrency token from the editor snapshot. */
  expectedUpdatedAt?: string
  name?: string
  notes?: string | null
  folderId?: string | null
  favorite?: boolean
  reprompt?: VaultReprompt
  /** Ordered login URI rows. `uri` remains the primary-row compatibility alias. */
  uris?: VaultLoginUri[]
  customFields?: VaultCustomFieldUpdate[]
}

interface LoginAuthorizationRequest {
  /** Short-lived, item-scoped capability issued by the main process. */
  authorizationToken?: string
}

export interface LoginIdRequest extends LoginAuthorizationRequest {
  id: string
}

/** Stale-safe locator for one main-process password-history entry. Never accepts plaintext. */
export interface PasswordHistoryEntryRequest extends LoginIdRequest {
  index: number
  lastUsedDate: string
  expectedUpdatedAt: string
}

export type PasswordHistoryRestoreRequest = PasswordHistoryEntryRequest

export interface PasskeyDeleteRequest extends LoginIdRequest {
  credentialId: string
  /** Optional optimistic-concurrency token from the item snapshot. */
  expectedUpdatedAt?: string
}

export type AttachmentOperationKind = 'download' | 'preview' | 'upload' | 'delete' | 'fix-legacy'

export type AttachmentOperationStage =
  | 'choosing-file'
  | 'reading-file'
  | 'encrypting'
  | 'downloading'
  | 'uploading'
  | 'deleting'
  | 'syncing'

export interface AttachmentProgressEvent {
  operationId: string
  itemId: string
  kind: AttachmentOperationKind
  stage: AttachmentOperationStage
  completedBytes: number
  totalBytes: number | null
}

interface AttachmentOperationRequest extends LoginIdRequest {
  operationId: string
}

export interface AttachmentTargetRequest extends AttachmentOperationRequest {
  attachmentId: string
}

export type AttachmentDownloadRequest = AttachmentTargetRequest

export interface AttachmentDownloadResult {
  canceled: boolean
  fileName: string
}

export type AttachmentPreviewRequest = AttachmentTargetRequest

export interface AttachmentPreviewResult {
  canceled: boolean
  fileName: string
  mediaType: 'image/jpeg' | 'image/png' | 'image/gif' | 'image/webp'
  dataUrl: string
}

/** Cached, read-only card face image shown in the vault list and card details. */
export interface CardCoverPreviewResult {
  attachmentId: string
  mediaType: AttachmentPreviewResult['mediaType']
  dataUrl: string
}

export type AttachmentUploadRequest = AttachmentOperationRequest

export interface AttachmentUploadCardCoverRequest extends AttachmentOperationRequest {
  sourceUrl: string
}

export type AttachmentUploadCardCoverFileRequest = AttachmentOperationRequest

export interface AttachmentUploadResult {
  canceled: boolean
  attachment: VaultAttachmentView | null
}

export type AttachmentDeleteRequest = AttachmentTargetRequest

export interface AttachmentDeleteResult {
  attachmentId: string
}

export type AttachmentFixLegacyRequest = AttachmentTargetRequest

export interface AttachmentFixLegacyResult {
  attachment: VaultAttachmentView
}

export interface AttachmentCancelRequest {
  operationId: string
}

export interface AttachmentCancelResult {
  canceled: boolean
}

export interface LoginAuthorizeRequest {
  id: string
  masterPassword: string
}

export const MAX_LOGIN_AUTHORIZE_MANY_IDS = 100_000

export interface LoginAuthorizeManyRequest {
  ids: string[]
  masterPassword: string
}

export interface LoginAuthorization {
  token: string
  expiresAt: number
}

export interface LoginFavoriteRequest extends LoginIdRequest {
  favorite: boolean
}

export interface LoginMoveRequest extends LoginIdRequest {
  folderId: string | null
}

export const MAX_LOGIN_BATCH_IDS = 500
export const MAX_LOGIN_PREFETCH_IDS = 48

export interface LoginBatchRequest {
  ids: string[]
  authorizationToken?: string
}

/** Active, non-reprompt item details requested only to warm the renderer's bounded cache. */
export interface LoginPrefetchRequest {
  ids: string[]
}

export interface LoginMoveManyRequest {
  ids: string[]
  folderId: string | null
  /** Item-scoped capabilities keyed by item ID. */
  authorizationTokens?: Record<string, string>
  authorizationToken?: string
}

export interface LoginEmptyTrashRequest {
  /** Item-scoped capabilities keyed by protected trash item ID. */
  authorizationTokens?: Record<string, string>
  authorizationToken?: string
}

type LoginSort = 'recent' | 'name' | 'frequency'

export const MAX_LOGIN_SEARCH_QUERY_LENGTH = 1_024

export interface LoginListRequest {
  sort?: LoginSort
  /** Main-process vault search query. Empty text has the same effect as an omitted query. */
  query?: string
  /** Omit to list every folder; use null for unfiled logins. */
  folderId?: string | null
  /** False/omitted lists active items; true lists only items in the trash. */
  deleted?: boolean
  /** True lists non-trash archived items; otherwise they are excluded. */
  archived?: boolean
}

export interface OrganizationView {
  id: string
  name: string
  status: number | null
  type: number | null
  enabled: boolean
  identifier: string | null
  hasPublicAndPrivateKeys: boolean
}

/**
 * Organization-authored vault banner for the active account. The strings are untrusted server
 * content already bounded in main; render them as plain text only.
 */
export interface PolicyBannerView {
  /** Opaque dismissal identity. Send it back unchanged to dismiss exactly this revision. */
  key: string
  header: string | null
  description: string
  /** Label of the acknowledge button, which dismisses the banner like the close control. */
  buttonText: string | null
  showAfterEveryLogin: boolean
}

export interface PolicyBannerDismissRequest {
  key: string
}

export interface CollectionView {
  id: string
  organizationId: string
  name: string
  externalId: string | null
  readOnly: boolean
  hidePasswords: boolean
  manage: boolean
  type: number
  assigned: boolean
}

export interface SharedLoginListRequest {
  organizationId?: string
  collectionId?: string
  query?: string
  sort?: LoginSort
}

export interface SharedLoginSummary extends LoginSummary {
  organizationId: string
  collectionIds: string[]
  shared: true
  edit: boolean
  viewPassword: boolean
  delete: boolean
  restore: boolean
}

export interface SharedLoginView extends LoginView {
  organizationId: string
  collectionIds: string[]
  shared: true
  edit: boolean
  viewPassword: boolean
  delete: boolean
  restore: boolean
}

export type SharedLoginCreateRequest = Omit<
  LoginCreateRequest,
  'folderId' | 'favorite' | 'reprompt'
> & {
  organizationId: string
  collectionIds: string[]
}

export type SharedLoginUpdateRequest = Omit<
  LoginUpdateRequest,
  'folderId' | 'favorite' | 'reprompt' | 'authorizationToken'
>

type EmergencyAccessStatus = 0 | 1 | 2 | 3 | 4

export interface EmergencyAccessView {
  id: string
  role: 'trusted' | 'granted'
  /** Null while a trusted-contact invitation is still pending acceptance. */
  subjectId: string | null
  name: string | null
  email: string
  type: number
  status: EmergencyAccessStatus
  waitTimeDays: number
  creationDate: string | null
  avatarColor: string | null
}

export interface LoginSummary {
  id: string
  type: VaultItemType
  name: string
  subtitle: string
  username: string
  uri: string | null
  /** Ordered URI metadata; empty for protected or trashed summaries. */
  uris: VaultLoginUri[]
  cardBrand?: string
  /** Safe summary metadata; the TOTP secret remains in the encrypted main process. */
  hasTotp?: boolean
  /** Safe summary count; passkey private material is never included. */
  passkeyCount?: number
  /** Safe summary count; history values are only available through an authorized narrow IPC. */
  passwordHistoryCount: number
  /** Safe summary count; attachment names are only available through an authorized item view. */
  attachmentCount: number
  folderId: string | null
  favorite: boolean
  /** Local successful copy/open count; never sent to the remote Bitwarden service. */
  usageCount: number
  lastUsedAt: string | null
  createdAt: string
  updatedAt: string
  deletedAt: string | null
  archivedAt: string | null
  reprompt: VaultReprompt
}

/**
 * A renderer-safe weak-password finding. Password values and derived password hashes remain in
 * main-process memory inside the decrypted-vault boundary.
 */
export interface VaultHealthWeakFinding {
  id: string
  name: string
  subtitle: string
  score: 0 | 1 | 2
}

/**
 * A renderer-safe reused-password finding. The reused password value never leaves main.
 */
export interface VaultHealthReusedFinding {
  id: string
  name: string
  subtitle: string
  reuseCount: number
}

/** A renderer-safe unsecured-site finding. The matching URI and its query never leave main. */
export interface VaultHealthUnsecuredWebsiteFinding {
  id: string
  name: string
}

/**
 * A renderer-safe exposed-password finding. Only the locally matched occurrence count crosses IPC;
 * the password and its complete SHA-1 hash remain in the main process.
 */
export interface VaultHealthExposedFinding {
  id: string
  name: string
  subtitle: string
  exposedCount: number
}

/**
 * Local vault-health results. Protected, archived, and trashed items are deliberately excluded.
 */
export interface VaultHealthReport {
  generatedAt: string
  totals: {
    analyzedCount: number
    weakPasswordCount: number
    reusedPasswordCount: number
    unsecuredWebsiteCount: number
    protectedSkippedCount: number
  }
  weakPasswords: VaultHealthWeakFinding[]
  reusedPasswords: VaultHealthReusedFinding[]
  unsecuredWebsites: VaultHealthUnsecuredWebsiteFinding[]
}

/**
 * Results from a user-initiated HIBP Pwned Passwords range check. The main process sends only a
 * five-character SHA-1 prefix to HIBP and compares the returned padded range locally.
 */
export interface VaultHealthExposedReport {
  generatedAt: string
  totals: {
    analyzedCount: number
    exposedPasswordCount: number
    protectedSkippedCount: number
  }
  exposedPasswords: VaultHealthExposedFinding[]
}

/** An explicit account-breach query. The complete address is sent through the configured
 * Vaultwarden server to HIBP, so this request must only be created after user confirmation. */
export interface VaultHealthAccountBreachRequest {
  email: string
}

export const MAX_ACCOUNT_BREACH_EMAIL_LENGTH = 254

/** Renderer-safe breach metadata. HIBP's HTML description is deliberately excluded. */
export interface VaultHealthAccountBreachFinding {
  name: string
  title: string
  domain: string
  breachDate: string
  addedDate: string
  pwnCount: number
  dataClasses: string[]
  isVerified: boolean
}

export type VaultHealthAccountBreachReport =
  | {
      generatedAt: string
      status: 'complete'
      breaches: VaultHealthAccountBreachFinding[]
    }
  | {
      generatedAt: string
      status: 'unavailable'
      reason: 'server-hibp-unconfigured'
      breaches: []
    }

type SyncState = 'unconfigured' | 'locked' | 'ready' | 'syncing' | 'error'

export type SyncErrorCode =
  | 'SYNC_AUTH_REQUIRED'
  | 'SYNC_NEW_DEVICE_REQUIRED'
  | 'SYNC_SSO_REQUIRED'
  | 'SYNC_DUO_FAILED'
  | 'SYNC_KEY_CONNECTOR_UNSUPPORTED'
  | 'SYNC_TRUSTED_DEVICE_UNSUPPORTED'
  | 'SYNC_UNSUPPORTED_ACCOUNT'
  | 'SYNC_NETWORK'
  | 'SYNC_INVALID_RESPONSE'
  | 'SYNC_INVALID_SSH_KEY'
  | 'SYNC_CONFLICT'
  | 'SYNC_FAILED'

export type SyncInvalidResponseStage =
  | 'prelogin'
  | 'authentication'
  | 'access-token'
  | 'response'
  | 'account'
  | 'organization'
  | 'folder'
  | 'cipher'
  | 'collection'
  | 'send'
  | 'snapshot'

/** Value-free, closed reasons safe to surface in renderer sync diagnostics. */
export type SyncInvalidResponseReason =
  | 'response-shape'
  | 'empty-response'
  | 'invalid-json'
  | 'non-object-response'
  | 'session-response'
  | 'prelogin-route-response'
  | 'kdf-settings'
  | 'kdf-parameters'
  | 'account-profile'
  | 'user-decryption-data'
  | 'organization-profile'
  | 'organization-key'
  | 'provider-organization-key'
  | 'folder-data'
  | 'unsupported-cipher-type'
  | 'cipher-data'
  | 'collection-data'
  | 'send-data'
  | 'snapshot-limit'

export interface SyncStatus {
  configured: boolean
  state: SyncState
  serverUrl?: string
  email?: string
  lastSyncAt?: string
  /** Renderer-safe failure category. Raw connector and server details never cross IPC. */
  lastError?: SyncErrorCode
  /**
   * Set only when the server reported that the account lacks premium, which official clients
   * require for archiving. Omitted when premium or when the server does not report it.
   */
  archiveRequiresPremium?: true
  /** Time of the latest failed attempt in the current application session. */
  lastErrorAt?: string
  /** Coarse, renderer-safe location for an incompatible sync snapshot. */
  lastErrorDetail?: SyncInvalidResponseStage
  /** Fixed, value-free reason set only for an incompatible sync response. */
  lastErrorReason?: SyncInvalidResponseReason
  /**
   * Set when the connected server enables bank account, driver's license, and passport items.
   * A configured account without it cannot create those types; existing ones stay editable.
   */
  newItemTypesEnabled?: true
  pendingImport?: {
    count: number
    startedAt: string
  }
  pendingPurge?: {
    startedAt: string
    remainingItems: number
    remainingFolders: number
  }
}

export interface SyncResolvePendingImportRequest {
  masterPassword: string
  confirmRetry: true
}

export interface SyncPurgePersonalVaultRequest {
  masterPassword: string
  confirmation: 'PURGE'
  confirmPurge: true
}

export type SyncPurgePersonalVaultResult =
  | { status: 'complete'; removedItems: number; removedFolders: number }
  | {
      status: 'pending'
      remainingItems: number
      remainingFolders: number
      startedAt: string
    }

export type SyncTwoFactorProvider = '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8'

/** Code-based methods the renderer may submit directly. */
export type SyncTwoFactorMethod = '0' | '1' | '3'

/** Personal Duo and organization Duo, both completed through the Duo Universal Prompt. */
export type SyncDuoTwoFactorProvider = '2' | '6'

/**
 * Starts a Duo login: main fetches a fresh Duo prompt, opens it in the system browser, and waits
 * for `submitDuoCallback` or `cancelDuo`. The prompt URL and its state never reach the renderer.
 */
export interface SyncDuoTwoFactorRequest {
  provider: SyncDuoTwoFactorProvider
  remember: boolean
}

export interface SyncConnectRequest {
  serverUrl: string
  email: string
  masterPassword: string
  twoFactorMethod?: SyncTwoFactorMethod
  twoFactorCode?: string
  webAuthnRemember?: boolean
  duo?: SyncDuoTwoFactorRequest
  newDeviceOtp?: string
}

export interface SyncUnlockRequest {
  masterPassword: string
  twoFactorMethod?: SyncTwoFactorMethod
  twoFactorCode?: string
  webAuthnRemember?: boolean
  duo?: SyncDuoTwoFactorRequest
  newDeviceOtp?: string
}

/**
 * Login with device for the configured account: main holds the request's private key and access
 * code; the renderer only ever sees the fingerprint phrase both devices display.
 */
export interface SyncLoginWithDeviceStart {
  fingerprint: string
}

/** Waits for approval, then signs in; the two-step fields answer a challenge after approval. */
export type SyncLoginWithDeviceCompleteRequest = Omit<SyncUnlockRequest, 'masterPassword'>

/** What the browser shows after Duo: the redirected page address, or a `code|state` pair. */
export interface SyncDuoCallbackRequest {
  callback: string
}

export interface SyncEmailTwoFactorCodeRequest {
  serverUrl: string
  email: string
  masterPassword: string
}

/** Credentials used only long enough to request a fresh new-device verification email. */
export interface SyncResendNewDeviceOtpRequest {
  serverUrl: string
  email: string
  masterPassword: string
}

export interface SyncResult extends SyncStatus {
  pulled: number
  pushed: number
  deleted: number
  conflicts: number
}

interface SyncTwoFactorRequiredResponse {
  kind: 'two-factor-required'
  providers: readonly SyncTwoFactorProvider[]
}

export type SyncConnectResponse =
  { kind: 'success'; result: SyncResult } | SyncTwoFactorRequiredResponse

export type SyncUnlockResponse =
  { kind: 'success'; result: SyncResult } | SyncTwoFactorRequiredResponse

export interface AccountSecurityProfile {
  name: string
  email: string
  avatarColor: string | null
  emailVerified: boolean
  twoFactorEnabled: boolean
}

/** Best-effort stale preflight; the server has no revision or If-Match precondition. */
export interface AccountProfileNameUpdateRequest {
  name: string
  expectedName: string
}

/** Best-effort stale preflight; `null` restores the server-selected default. */
export interface AccountProfileAvatarUpdateRequest {
  avatarColor: string | null
  expectedAvatarColor: string | null
}

interface AccountDeviceView {
  name: string
  type: number
  createdAt: string
  lastActivityAt: string | null
  current: boolean
  trusted: boolean
  pendingAuthRequest: boolean
}

export type AccountDevicesResult =
  { status: 'available'; devices: AccountDeviceView[] } | { status: 'unavailable' }

/** Renderer-safe, short-lived view of a Bitwarden Login with device request. */
export interface LoginApprovalPrompt {
  token: string
  fingerprint: string
  requestDeviceType: string
  createdAt: string
  expiresAt: string
}

export interface LoginApprovalResponse {
  token: string
  fingerprint: string
  approved: boolean
}

export interface AccountApiKeyCopyRequest {
  masterPassword: string
  rotate: boolean
  /** Must be true for rotation; ignored values are rejected rather than coerced. */
  confirmRotation: boolean
}

export interface AccountApiKeyCopyResult {
  rotated: boolean
  revisionDate: string
}

export interface AccountTwoFactorProvider {
  type: number
  enabled: boolean
}

export interface AccountTwoFactorDisableRequest {
  /** Personal providers only: Authenticator, Email, Duo, YubiKey OTP, or WebAuthn. */
  type: 0 | 1 | 2 | 3 | 7
  masterPassword: string
  /** Destructive mutations require an explicit renderer confirmation. */
  confirm: true
}

export const ACCOUNT_SESSION_DEAUTHORIZATION_CONFIRMATION = 'deauthorize all sessions'

export interface AccountSessionDeauthorizationRequest {
  masterPassword: string
  confirmation: typeof ACCOUNT_SESSION_DEAUTHORIZATION_CONFIRMATION
  confirm: true
}

export interface AccountRecoveryCodeCopyRequest {
  masterPassword: string
}

export interface AccountAuthenticatorSetupRequest {
  masterPassword: string
}

export interface AccountAuthenticatorSetup {
  sessionId: string
  key: string
  requiresMasterPassword: boolean
  expiresAt: number
}

export interface AccountAuthenticatorSetupLocator {
  sessionId: string
}

export interface AccountAuthenticatorCompleteRequest extends AccountAuthenticatorSetupLocator {
  token: string
  masterPassword?: string
}

export interface AccountEmailTwoFactorSetupRequest {
  masterPassword: string
}

export interface AccountEmailTwoFactorSetup {
  sessionId: string
  requiresMasterPassword: boolean
  expiresAt: number
}

export interface AccountEmailTwoFactorSendRequest {
  sessionId: string
  email: string
  masterPassword?: string
}

export interface AccountEmailTwoFactorCompleteRequest {
  sessionId: string
  token: string
  masterPassword?: string
}

/** Renderer-safe metadata for a server-registered account WebAuthn key. */
export interface AccountWebAuthnKeyView {
  /** Server-assigned numeric slot; never a WebAuthn credential identifier. */
  id: number
  name: string
  migrated: boolean
}

/** Re-authentication input for listing registered account WebAuthn keys. */
export interface AccountWebAuthnKeysRequest {
  masterPassword: string
}

/** The browser ceremony stays main-only; the renderer can only name the new key. */
export interface AccountWebAuthnKeyEnrollmentRequest {
  masterPassword: string
  name: string
}

/** Removing a registered account WebAuthn key requires explicit confirmation. */
export interface AccountWebAuthnKeyRemovalRequest {
  id: number
  masterPassword: string
  confirm: true
}

export interface GlobalEquivalentDomainView {
  type: number
  domains: string[]
  excluded: boolean
}

/** Account-scoped domain rules fetched from the configured Bitwarden-compatible server. */
export interface EquivalentDomainSettingsView {
  equivalentDomains: string[][]
  globalEquivalentDomains: GlobalEquivalentDomainView[]
  /** SHA-256 revision used to reject stale replacement writes. */
  revision: string
}

export interface EquivalentDomainSettingsUpdate {
  equivalentDomains: string[][]
  excludedGlobalEquivalentDomains: number[]
  expectedRevision: string
}

/** Renderer-safe metadata for a personal file Send. File bytes and URLs remain in main. */
interface SendFileView {
  id: string
  fileName: string
  size: number
  sizeName: string | null
}

/** Renderer-safe metadata for a personal Send. Encryption keys and proofs remain in main. */
export interface SendView {
  id: string
  accessId: string
  type: 'text' | 'file'
  name: string
  notes: string | null
  text: string
  file?: SendFileView
  hidden: boolean
  maxAccessCount: number | null
  accessCount: number
  revisionDate: string
  expirationDate: string | null
  deletionDate: string
  disabled: boolean
  hideEmail: boolean
  authType: 'none' | 'password' | 'email'
  passwordProtected: boolean
}

export interface SendCreateRequest {
  name: string
  notes?: string | null
  text: string
  hidden?: boolean
  maxAccessCount?: number | null
  expirationDate?: string | null
  deletionDate?: string | null
  password?: string | null
  disabled?: boolean
  hideEmail?: boolean
}

/** File selection happens in the main process; the renderer sends metadata only. */
export interface SendFileCreateRequest {
  operationId: string
  name: string
  notes?: string | null
  maxAccessCount?: number | null
  expirationDate?: string | null
  deletionDate?: string | null
  password?: string | null
  disabled?: boolean
  hideEmail?: boolean
}

export interface SendFileCreateResult {
  canceled: boolean
  send: SendView | null
}

export interface SendFileDownloadRequest {
  id: string
  password?: string | null
}

export interface SendFileDownloadResult {
  canceled: boolean
  fileName: string
}

export interface SendUpdateRequest extends SendCreateRequest {
  id: string
}

export interface SendIdRequest {
  id: string
}

/** Decrypted non-password fields and safe metadata for an authorized item detail view. */
export interface LoginView extends LoginSummary {
  /** Renderer-safe metadata shown only after the item-detail authorization gate. */
  passwordUpdatedAt: string | null
  notes: string | null
  hasTotp: boolean
  passkeys: PasskeyView[]
  customFields: VaultCustomFieldView[]
  attachments: VaultAttachmentView[]
  cardholderName: string
  brand: string
  expMonth: string
  expYear: string
  title: string
  firstName: string
  middleName: string
  lastName: string
  address1: string
  address2: string
  address3: string
  city: string
  state: string
  postalCode: string
  country: string
  company: string
  email: string
  phone: string
  identityUsername: string
  publicKey: string
  fingerprint: string
  bankName: string
  nameOnAccount: string
  accountType: string
  routingNumber: string
  branchNumber: string
  bankContactPhone: string
  dateOfBirth: string
  issuingCountry: string
  issuingState: string
  issueDate: string
  expirationDate: string
  issuingAuthority: string
  licenseClass: string
  surname: string
  givenName: string
  sex: string
  birthPlace: string
  nationality: string
  passportType: string
}

/** Renderer-safe attachment metadata. Wrapped keys, URLs, paths, and bytes remain in main. */
export interface VaultAttachmentView {
  id: string
  fileName: string
  size: number
  sizeName: string
  legacy: boolean
}

/** Safe metadata for a synced passkey. Private key material is intentionally omitted. */
export interface PasskeyView {
  credentialId: string
  rpId: string
  rpName: string | null
  userHandle: string | null
  userName: string | null
  userDisplayName: string | null
  discoverable: boolean
  creationDate: string
}

export interface TotpCodeView {
  code: string
  period: number
  remainingSeconds: number
}

export interface LoginContextMenuRequest extends LoginIdRequest {
  x?: number
  y?: number
  hasTotp?: boolean
}

export interface LoginOpenUriRequest extends LoginIdRequest {
  /** Defaults to the primary URI for older callers. */
  uriIndex?: number
}

export type VaultSecretField =
  | 'password'
  | 'number'
  | 'code'
  | 'ssn'
  | 'passportNumber'
  | 'licenseNumber'
  | 'privateKey'
  | 'accountNumber'
  | 'pin'
  | 'swiftCode'
  | 'iban'
  | 'nationalIdentificationNumber'
export type VaultEditorSecretField = VaultSecretField | 'totp'
export type VaultCopyField =
  | VaultSecretField
  | 'username'
  | 'identityUsername'
  | 'uri'
  | 'email'
  | 'phone'
  | 'publicKey'
  | 'fingerprint'
  | 'cardholderName'
  | 'brand'
  | 'cardExpiration'
  | 'nameOnAccount'
  | 'routingNumber'
  | 'branchNumber'
  | 'firstName'
  | 'middleName'
  | 'lastName'
  | 'givenName'
  | 'surname'

export interface ItemFieldRequest extends LoginIdRequest {
  field: VaultCopyField
  /** Required only to address a non-primary URI; defaults to zero. */
  uriIndex?: number
}

export interface EditorSecretsRequest extends LoginIdRequest {
  expectedUpdatedAt: string
}

export interface EditorSecretsView {
  fields: Partial<Record<VaultEditorSecretField, string>>
  customFields: Array<{ source: VaultCustomFieldSource; value: string }>
}

export interface CustomFieldRequest extends LoginIdRequest {
  expectedUpdatedAt: string
  /** Expected renderer snapshot metadata; main rejects stale index/name/type/link mappings. */
  source: VaultCustomFieldSource
}

export type GeneratorCredentialCategory = 'password' | 'username' | 'email'
export type GeneratorCredentialAlgorithm =
  'password' | 'passphrase' | 'username' | 'subaddress' | 'catchall'

interface GeneratorPasswordOptions {
  length?: number
  uppercase?: boolean
  lowercase?: boolean
  numbers?: boolean
  special?: boolean
  minUppercase?: number
  minLowercase?: number
  minNumber?: number
  minSpecial?: number
  avoidAmbiguous?: boolean
}

interface GeneratorPassphraseOptions {
  wordCount?: number
  separator?: string
  capitalize?: boolean
  includeNumber?: boolean
}

interface GeneratorRandomWordOptions {
  capitalize?: boolean
  includeNumber?: boolean
}

export type CredentialGeneratorRequest =
  | { algorithm: 'password'; options: GeneratorPasswordOptions }
  | { algorithm: 'passphrase'; options: GeneratorPassphraseOptions }
  | { algorithm: 'username'; options: GeneratorRandomWordOptions }
  | { algorithm: 'subaddress'; email: string }
  | { algorithm: 'catchall'; domain: string }

/** Official encrypted local generator-history JSON shape. */
export interface GeneratorHistoryEntry {
  credential: string
  category: GeneratorCredentialCategory
  generationDate: number
  algorithm?: GeneratorCredentialAlgorithm
}

/** Stale-safe reference to one history row; it never accepts credential plaintext. */
export interface GeneratorHistoryLocator {
  index: number
  generationDate: number
  category: GeneratorCredentialCategory
  algorithm?: GeneratorCredentialAlgorithm
}

/** Opaque handle for copying one short-lived, main-process-staged generated credential. */
export interface GeneratedCredentialCopyRequest {
  token: string
}

export interface CredentialGeneratorResult extends GeneratorHistoryEntry {
  algorithm: GeneratorCredentialAlgorithm
  copyToken: string
}

/** Main-process-only SSH key material. This type must never cross the preload bridge. */
export interface SshKeyMaterial {
  privateKey: string
  publicKey: string
  fingerprint: string
}

/** Renderer-safe handle for main-process-only SSH key material. */
interface SshKeyMaterialSession {
  status: 'ready'
  token: string
  expiresAt: number
  publicKey: string
  fingerprint: string
}

export type SshKeyGenerationResult =
  SshKeyMaterialSession | { status: 'error'; code: 'SessionUnavailable' | 'SessionLimitReached' }

/** Renderer-safe result of an SSH clipboard import. Private key material remains in main only. */
export type SshKeyImportResult =
  | { status: 'awaitingPassphrase'; token: string; expiresAt: number }
  | SshKeyMaterialSession
  | {
      status: 'error'
      code:
        | 'EmptyClipboard'
        | 'ClipboardTooLarge'
        | 'ParsingError'
        | 'UnsupportedKeyType'
        | 'WrongPassword'
        | 'InvalidPassphrase'
        | 'SessionUnavailable'
        | 'SessionLimitReached'
    }

export interface SshKeyImportPassphraseRequest {
  token: string
  passphrase: string
}

export interface SshKeyImportCancelRequest {
  token: string
}

/** The token identifies main-process-only generated or imported material. SSH fields are ignored. */
export interface SshKeyCreateImportedRequest extends LoginCreateRequest {
  importToken: string
}

/** The token identifies main-process-only generated or imported material. SSH fields are ignored. */
export interface SshKeyUpdateImportedRequest extends LoginUpdateRequest {
  importToken: string
}

export type AppTheme = 'system' | 'light' | 'dark'

/** Matches Bitwarden's SSH agent prompt behavior values. */
export type SshAgentPromptBehavior = 'always' | 'never' | 'rememberUntilLock'

/** Stable, renderer-safe SSH agent lifecycle failures. Raw OS errors stay in main. */
export type SshAgentStatusErrorCode =
  | 'SOCKET_IN_USE'
  | 'SOCKET_PATH_UNSAFE'
  | 'SOCKET_PATH_CHANGED'
  | 'SOCKET_PERMISSION_DENIED'
  | 'PIPE_IN_USE'
  | 'START_FAILED'
  | 'STOP_FAILED'

export interface SshAgentStatus {
  enabled: boolean
  running: boolean
  state: 'stopped' | 'starting' | 'ready' | 'error'
  /** Unix socket path or the fixed Windows OpenSSH named pipe. */
  endpoint?: string
  identityCount: number
  lastError?: SshAgentStatusErrorCode
}

/** Public metadata only. The bytes being signed and all key material remain in main. */
export interface SshAgentApprovalPrompt {
  requestId: string
  expiresAt: number
  itemId: string
  itemName: string
  fingerprint: string
  promptBehavior: SshAgentPromptBehavior
  requiresAgentApproval: boolean
  requiresReprompt: boolean
  processName?: string
  forwarded: boolean
  hostFingerprint?: string
  namespace?: 'git' | 'file' | 'unsupported'
  rsaHash?: 'sha256' | 'sha512'
}

export interface SshAgentApprovalResponse {
  requestId: string
  approved: boolean
  /** Existing renderer-bound reprompt capability, never a password or key. */
  authorizationToken?: string
}

export type PasskeyCeremonyKind = 'create' | 'get'
export type PasskeyUserVerificationRequirement = 'required' | 'preferred' | 'discouraged'
export type PasskeyVerificationMethod = 'none' | 'touch-id' | 'master-password'

/** Renderer-safe metadata only. Protocol bytes, credential IDs, and vault revisions stay in main. */
interface PasskeyApprovalChoice {
  /** Request-local opaque identifier; it is not a WebAuthn credential ID. */
  id: string
  label: string
  detail?: string
  /** Display-only policy metadata. The actual reprompt proof is verified in main. */
  requiresReprompt: boolean
}

export interface PasskeyApprovalPrompt {
  requestId: string
  expiresAt: number
  kind: PasskeyCeremonyKind
  rpId: string
  rpName: string
  userVerification: PasskeyUserVerificationRequirement
  choices: readonly PasskeyApprovalChoice[]
  verificationMethods: readonly Exclude<PasskeyVerificationMethod, 'none'>[]
  userName?: string
  userDisplayName?: string
}

/** Consent and method selection are not proof that user verification succeeded. */
export interface PasskeyApprovalResponse {
  requestId: string
  approved: boolean
  selectedChoiceId?: string
  verificationMethod?: PasskeyVerificationMethod
}

/** Sends a password directly to a request-bound main-process verifier; no capability is returned. */
export interface PasskeyApprovalVerificationRequest {
  requestId: string
  selectedChoiceId?: string
  masterPassword: string
}

export type AutofillPromptErrorCode =
  | 'NO_MATCHES'
  | 'LOCKED'
  | 'REPROMPT_REQUIRED'
  | 'ACCESSIBILITY_PERMISSION_DENIED'
  | 'UNSUPPORTED_APPLICATION'
  | 'URL_UNAVAILABLE'
  | 'FOCUSED_WINDOW_UNAVAILABLE'
  | 'FOCUSED_ELEMENT_UNAVAILABLE'
  | 'FOCUSED_FIELD_NOT_EDITABLE'
  | 'FOCUSED_FIELD_OUTSIDE_WEB_CONTENT'
  | 'ADDRESS_FIELD_FOCUSED'
  | 'TARGET_NOT_FOUND'
  | 'CONTEXT_CHANGED'
  | 'FILL_FAILED'
  | 'UNAVAILABLE'

interface AutofillChoice {
  readonly id: string
  readonly name: string
  /** Empty for protected items until the main app performs item reprompt. */
  readonly username: string
  readonly hostname: string
  readonly reprompt: VaultReprompt
}

/** Renderer-safe state for the isolated quick-access window. */
export interface AutofillPrompt {
  readonly requestId: string
  readonly browser: string
  readonly hostname: string
  readonly status: 'ready' | 'filling' | 'error'
  readonly choices: readonly AutofillChoice[]
  readonly error?: AutofillPromptErrorCode
}

export interface AutofillSelectionRequest {
  readonly requestId: string
  readonly itemId: string
}

export interface AutofillPromptRequest {
  readonly requestId: string
}

/** Renderer-safe macOS AutoFill state. Browser context and credentials stay in main. */
export interface AutofillFeatureStatus {
  readonly available: boolean
  readonly enabled: boolean
  readonly shortcutRegistered: boolean
  readonly accessibilityTrusted: boolean
}

/** Upper bound keeps storage, IPC, and timer calculations within safe limits. */
export const MAX_VAULT_TIMEOUT_MINUTES = 525_600

export type AppLanguagePreference = 'system' | 'en' | 'zh-CN' | 'zh-TW' | 'ja'

/**
 * Timeout policy is deliberately closed: only policies implemented by the
 * main process may be persisted or accepted from a renderer.
 */
export type VaultTimeoutPolicy =
  | { readonly type: 'appInactivity'; readonly minutes: number }
  | { readonly type: 'systemIdle' }
  | { readonly type: 'onRestart' }

export interface AppSettings {
  contentProtection: boolean
  showWebsiteIcons: boolean
  /** Whether the installed desktop app starts when the current OS user signs in. */
  startAtLogin: boolean
  /** Electron only supports login items for packaged macOS and Windows apps. */
  startAtLoginAvailable: boolean
  /** macOS registered the login item, but the user still needs to approve it in System Settings. */
  startAtLoginNeedsApproval: boolean
  vaultTimeoutPolicy: VaultTimeoutPolicy
  lockOnScreenLock: boolean
  lockOnSuspend: boolean
  clearClipboardSeconds: 0 | 15 | 30 | 60 | 120
  defaultSort: LoginSort
  theme: AppTheme
  language: AppLanguagePreference
  /** Enables the selected macOS cross-browser AutoFill shortcut. */
  autofillEnabled: boolean
  /** A validated global shortcut chosen from BearWarden's conflict-aware presets. */
  autofillShortcut: AutofillShortcut
  /** Whether BearWarden exposes SSH keys through the local SSH agent socket. */
  sshAgentEnabled: boolean
  /** Controls whether individual SSH signing requests require user approval. */
  sshAgentPromptBehavior: SshAgentPromptBehavior
  /** Whether the OS can currently perform biometric unlock; availability can change. */
  touchIdAvailable: boolean
  /** Whether this account has an enrolled unlock secret, even during a temporary OS outage. */
  touchIdEnabled: boolean
}

export type AppSettingsUpdate = Partial<
  Omit<
    AppSettings,
    'startAtLoginAvailable' | 'startAtLoginNeedsApproval' | 'touchIdAvailable' | 'touchIdEnabled'
  >
>

export interface TouchIdEnableRequest {
  masterPassword: string
}

export interface RendererErrorLogRequest {
  kind: 'renderer-console-error' | 'renderer-window-error' | 'renderer-unhandled-rejection'
  message: string
  stack?: string
  filename?: string
  lineno?: number
  colno?: number
}

export type AppUpdateStatus =
  'idle' | 'checking' | 'available' | 'downloading' | 'downloaded' | 'error' | 'disabled'

export type AppManualUpdateSource = 'homebrew' | 'github'

/** Shown in the update dialog and copied by main through `app-update:copy-homebrew-command`. */
export const HOMEBREW_UPGRADE_COMMAND = 'brew upgrade --cask gnehs/tap/bearwarden'

/** Renderer-safe update metadata. Provider URLs, file paths, and raw errors stay in main. */
export interface AppUpdateState {
  readonly status: AppUpdateStatus
  readonly currentVersion: string
  readonly availableVersion: string | null
  /** Download completion percentage in the inclusive 0-100 range. */
  readonly progress: number | null
  /** False on platforms where this build cannot safely install an update automatically. */
  readonly canAutoInstall: boolean
  /** Recommended fallback when this build cannot safely install an update automatically. */
  readonly manualUpdateSource: AppManualUpdateSource
}
