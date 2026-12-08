import { useLingui } from '@lingui/react/macro'
import { CircleFadingArrowUp } from 'lucide-react'
import { useState } from 'react'
import { useStore } from 'zustand'
import { useCopyFeedback } from '../hooks/use-copy-feedback'
import { HOMEBREW_UPGRADE_COMMAND } from '../../../shared/vault-contract'
import { runUpdateAction } from '../lib/app-update-ui'
import { appUpdates } from '../stores/app-update-store'
import { CopyFeedbackIcon } from './CopyFeedbackIcon'
import { TooltipIconButton } from './VaultShell-primitives'
import { Button } from './ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle
} from './ui/dialog'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from './ui/input-group'

const copyKey = 'homebrew-upgrade-command'

export default function AppUpdateButton(): React.JSX.Element | null {
  const { t } = useLingui()
  const updateState = useStore(appUpdates.store, (state) => state.updateState)
  const [open, setOpen] = useState(false)
  const { copiedKey, clearCopied, showCopied } = useCopyFeedback()

  if (updateState?.status !== 'available') return null

  const version = updateState.availableVersion ? ` ${updateState.availableVersion}` : ''
  const usesHomebrew = !updateState.canAutoInstall && updateState.manualUpdateSource === 'homebrew'
  const copied = copiedKey === copyKey

  async function copyCommand(): Promise<void> {
    clearCopied()
    try {
      await window.bearwarden.updater.copyHomebrewCommand()
      showCopied(copyKey)
    } catch {
      clearCopied()
    }
  }

  function startUpdate(): void {
    if (!updateState) return
    runUpdateAction(
      updateState.canAutoInstall
        ? () => window.bearwarden.updater.download()
        : () => window.bearwarden.updater.openReleasePage()
    )
    if (updateState.canAutoInstall) setOpen(false)
  }

  return (
    <>
      <TooltipIconButton
        variant="outline"
        size="icon"
        className="rounded-full border-(--glass-ring) bg-(--glass-surface) text-sky-600 shadow-[0_1px_2px_color-mix(in_oklch,var(--shadow-color)_12%,transparent)] backdrop-blur-xl backdrop-saturate-150 hover:text-sky-600 dark:text-sky-400 dark:hover:text-sky-400"
        type="button"
        label={t`Update available`}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen(true)}
      >
        <CircleFadingArrowUp aria-hidden="true" />
      </TooltipIconButton>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{t`BearWarden${version} update available`}</DialogTitle>
            <DialogDescription>
              {updateState.canAutoInstall
                ? t`When the download is complete, you can choose when to restart and install.`
                : usesHomebrew
                  ? t({
                      message: `Run the following command in Terminal to update. You can also download the latest version from GitHub Releases.`,
                      comment:
                        'Update instructions dialog on macOS. The Homebrew upgrade command is shown in a copyable field below this text.'
                    })
                  : t`This installation format must currently be downloaded manually from GitHub Releases.`}
            </DialogDescription>
          </DialogHeader>
          {usesHomebrew && (
            <InputGroup>
              <InputGroupInput
                className="font-mono text-xs"
                value={HOMEBREW_UPGRADE_COMMAND}
                readOnly
                aria-label={t`Homebrew update command`}
                onFocus={(event) => event.currentTarget.select()}
              />
              <InputGroupAddon align="inline-end">
                <InputGroupButton
                  aria-label={
                    copied ? t`Homebrew update command copied` : t`Copy Homebrew update command`
                  }
                  onClick={() => void copyCommand()}
                >
                  <CopyFeedbackIcon copied={copied} placement="inline-start" />
                  {copied ? t`Copied` : t`Copy`}
                </InputGroupButton>
              </InputGroupAddon>
            </InputGroup>
          )}
          <DialogFooter showCloseButton>
            <Button type="button" onClick={startUpdate}>
              {updateState.canAutoInstall ? t`Download update` : t`Go to download`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
