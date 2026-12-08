import { clipboard, type BrowserWindow } from 'electron'
import {
  buildSyncDiagnosticReport,
  type SyncDiagnosticReportRequest
} from '../shared/sync-diagnostic-report'
import type {
  SyncErrorCode,
  SyncInvalidResponseReason,
  SyncInvalidResponseStage
} from '../shared/vault-contract'
import { exactRecord, publicInvalidInput } from './renderer-bridge-input'
import { handleIpc, isTrustedVaultSender, type IpcDisposer } from './typed-ipc'

const MAX_SERVER_URL_LENGTH = 2048
const SYNC_ERROR_CODE = /^SYNC_[A-Z_]{1,48}$/
const DIAGNOSTIC_TOKEN = /^[a-z][a-z-]{0,63}$/
const TIMESTAMP_TEXT = /^[0-9A-Za-z:.+-]{1,64}$/

export interface SyncDiagnosticClipboardOptions {
  getMainWindow: () => BrowserWindow | null
  appVersion: string
  writeClipboardText?: (text: string) => void
}

function optionalMatch(value: unknown, pattern: RegExp): string | undefined {
  if (value === undefined) return undefined
  if (typeof value !== 'string' || !pattern.test(value)) throw publicInvalidInput()
  return value
}

/**
 * Narrows the renderer request to closed tokens. The report builder already omits the
 * server URL, but a bounded string is still required so the payload cannot carry bulk data.
 */
export function parseSyncDiagnosticReportRequest(input: unknown): SyncDiagnosticReportRequest {
  const record = exactRecord(input, ['code', 'detail', 'reason', 'occurredAt', 'serverUrl'])
  const code = optionalMatch(record['code'], SYNC_ERROR_CODE)
  if (code === undefined) throw publicInvalidInput()
  const detail = optionalMatch(record['detail'], DIAGNOSTIC_TOKEN)
  const reason = optionalMatch(record['reason'], DIAGNOSTIC_TOKEN)
  const occurredAt = optionalMatch(record['occurredAt'], TIMESTAMP_TEXT)
  const serverUrl = record['serverUrl']
  if (
    serverUrl !== undefined &&
    (typeof serverUrl !== 'string' || serverUrl.length > MAX_SERVER_URL_LENGTH)
  ) {
    throw publicInvalidInput()
  }
  return {
    code: code as SyncErrorCode,
    ...(detail === undefined ? {} : { detail: detail as SyncInvalidResponseStage }),
    ...(reason === undefined ? {} : { reason: reason as SyncInvalidResponseReason }),
    ...(occurredAt === undefined ? {} : { occurredAt }),
    ...(serverUrl === undefined ? {} : { serverUrl })
  }
}

/** Copies the allowlisted sync diagnostic report from main, where clipboard writes are permitted. */
export function registerSyncDiagnosticClipboard(
  options: SyncDiagnosticClipboardOptions
): IpcDisposer {
  const writeText = options.writeClipboardText ?? ((text: string) => clipboard.writeText(text))
  return handleIpc('sync:copy-diagnostic-report', (event, input) => {
    if (!isTrustedVaultSender(event, options.getMainWindow())) throw publicInvalidInput()
    const request = parseSyncDiagnosticReportRequest(input)
    writeText(buildSyncDiagnosticReport({ ...request, appVersion: options.appVersion }))
  })
}
