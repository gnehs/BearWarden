import { beforeEach, describe, expect, it, vi } from 'vitest'

const electronMock = vi.hoisted(() => ({
  handlers: new Map<string, (event: unknown, input?: unknown) => unknown>(),
  removeHandler: vi.fn()
}))

vi.mock('electron', () => ({
  ipcMain: {
    handle: vi.fn((channel: string, handler: (event: unknown, input?: unknown) => unknown) => {
      electronMock.handlers.set(channel, handler)
    }),
    removeHandler: electronMock.removeHandler
  }
}))

import { registerSyncDiagnosticClipboard } from './sync-diagnostic-clipboard'

const mainFrame = { url: 'app://bearwarden/index.html' }
const webContents = { mainFrame, getURL: () => mainFrame.url }
const trustedEvent = { sender: webContents, senderFrame: mainFrame }

function register(): {
  copy: (event: unknown, input?: unknown) => unknown
  write: ReturnType<typeof vi.fn>
} {
  const write = vi.fn()
  registerSyncDiagnosticClipboard({
    getMainWindow: () => ({ isDestroyed: () => false, webContents }) as never,
    appVersion: '0.1.29',
    writeClipboardText: write
  })
  return { copy: electronMock.handlers.get('sync:copy-diagnostic-report')!, write }
}

describe('sync diagnostic clipboard IPC', () => {
  beforeEach(() => electronMock.handlers.clear())

  it('builds the allowlisted report in main with the main app version', () => {
    const { copy, write } = register()

    copy(trustedEvent, {
      code: 'SYNC_INVALID_RESPONSE',
      detail: 'cipher',
      reason: 'response-shape',
      occurredAt: '2026-07-23T01:02:03.000Z',
      serverUrl: 'https://vault.example.com/private-path'
    })

    const report = write.mock.calls[0]?.[0] as string
    expect(report).toContain('App version: 0.1.29')
    expect(report).toContain('Error code: SYNC_INVALID_RESPONSE')
    expect(report).toContain('Server kind: self-hosted')
    expect(report).not.toContain('example.com')
  })

  it.each([
    undefined,
    'free text',
    {},
    { code: 'not a code' },
    { code: 'SYNC_FAILED', detail: 'Line one\nLine two' },
    { code: 'SYNC_FAILED', occurredAt: 'x'.repeat(65) },
    { code: 'SYNC_FAILED', serverUrl: 'h'.repeat(2049) },
    { code: 'SYNC_FAILED', extra: 'value' }
  ])('rejects %j without touching the clipboard', (input) => {
    const { copy, write } = register()

    expect(() => copy(trustedEvent, input)).toThrow('BEARWARDEN:INVALID_INPUT')
    expect(write).not.toHaveBeenCalled()
  })

  it('rejects senders other than the main frame', () => {
    const { copy, write } = register()

    expect(() => copy({ sender: webContents, senderFrame: null }, { code: 'SYNC_FAILED' })).toThrow(
      'BEARWARDEN:INVALID_INPUT'
    )
    expect(write).not.toHaveBeenCalled()
  })
})
