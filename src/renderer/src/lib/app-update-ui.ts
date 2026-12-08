import { msg } from '@lingui/core/macro'
import { toast } from 'sonner'
import type { AppUpdateState } from '../../../shared/vault-contract'
import { i18n } from '../i18n'

const updateToastId = 'app-update'

export const homebrewUpgradeCommand = 'brew upgrade --cask gnehs/tap/bearwarden'

export function runUpdateAction(action: () => Promise<unknown>): void {
  void action().catch(() => {
    toast.error(i18n._(msg`Unable to perform the update action. Please try again later.`), {
      id: updateToastId
    })
  })
}

export function presentAppUpdateState(state: AppUpdateState, showError = false): void {
  const version = state.availableVersion ? ` ${state.availableVersion}` : ''

  switch (state.status) {
    case 'available':
      // Availability is shown by the titlebar update button, which opens the instructions dialog.
      toast.dismiss(updateToastId)
      return
    case 'downloading':
      toast.loading(i18n._(msg`Downloading BearWarden${version}`), {
        id: updateToastId,
        duration: Infinity,
        description: `${Math.round(state.progress ?? 0)}%`
      })
      return
    case 'downloaded':
      toast.success(i18n._(msg`BearWarden${version} is ready`), {
        id: updateToastId,
        duration: Infinity,
        description: i18n._(msg`The new version will be installed after restarting.`),
        action: {
          label: i18n._(msg`Restart and install`),
          onClick: () => runUpdateAction(() => window.bearwarden.updater.install())
        }
      })
      return
    case 'error':
      if (showError) {
        toast.error(i18n._(msg`Unable to download update`), {
          id: updateToastId,
          description: i18n._(msg`Check your network connection and try again later.`)
        })
      }
      return
    case 'disabled':
    case 'idle':
      toast.dismiss(updateToastId)
      return
    case 'checking':
      return
    default:
      state.status satisfies never
  }
}
