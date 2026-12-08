import { beforeEach, describe, expect, it, vi } from 'vitest'
import { toast } from 'sonner'
import type { AppUpdateState } from '../../../shared/vault-contract'
import { presentAppUpdateState } from '../lib/app-update-ui'

vi.mock('sonner', () => ({
  toast: {
    dismiss: vi.fn(),
    error: vi.fn(),
    info: vi.fn(),
    loading: vi.fn(),
    success: vi.fn()
  }
}))

function updateState(overrides: Partial<AppUpdateState> = {}): AppUpdateState {
  return {
    status: 'idle',
    currentVersion: '1.0.0',
    availableVersion: null,
    progress: null,
    canAutoInstall: true,
    manualUpdateSource: 'github',
    ...overrides
  }
}

describe('app update notifications', () => {
  beforeEach(() => vi.clearAllMocks())

  it('leaves update availability to the titlebar button', () => {
    presentAppUpdateState(
      updateState({ status: 'available', availableVersion: '1.1.0', canAutoInstall: false })
    )

    expect(toast.info).not.toHaveBeenCalled()
    expect(toast.dismiss).toHaveBeenCalledWith('app-update')
  })

  it('shows bounded download progress and an explicit restart action', () => {
    presentAppUpdateState(
      updateState({ status: 'downloading', availableVersion: '1.1.0', progress: 49.6 })
    )
    expect(toast.loading).toHaveBeenCalledWith(
      '正在下載 BearWarden 1.1.0',
      expect.objectContaining({ description: '50%' })
    )

    presentAppUpdateState(
      updateState({ status: 'downloaded', availableVersion: '1.1.0', progress: 100 })
    )
    expect(toast.success).toHaveBeenCalledWith(
      'BearWarden 1.1.0 已準備就緒',
      expect.objectContaining({
        action: expect.objectContaining({ label: '重新啟動並安裝' })
      })
    )
  })

  it('keeps background check failures quiet but reports download failures', () => {
    const error = updateState({ status: 'error' })
    presentAppUpdateState(error)
    expect(toast.error).not.toHaveBeenCalled()

    presentAppUpdateState(error, true)
    expect(toast.error).toHaveBeenCalledWith('無法下載更新', expect.any(Object))
  })

  it.each(['idle', 'disabled'] as const)('dismisses notifications while %s', (status) => {
    presentAppUpdateState(updateState({ status }))

    expect(toast.dismiss).toHaveBeenCalledWith('app-update')
  })

  it('keeps active update checks quiet', () => {
    presentAppUpdateState(updateState({ status: 'checking' }))

    expect(toast.info).not.toHaveBeenCalled()
    expect(toast.loading).not.toHaveBeenCalled()
    expect(toast.success).not.toHaveBeenCalled()
    expect(toast.error).not.toHaveBeenCalled()
    expect(toast.dismiss).not.toHaveBeenCalled()
  })
})
