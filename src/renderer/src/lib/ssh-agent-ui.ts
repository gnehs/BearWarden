import { msg } from '@lingui/core/macro'
import type { SshAgentApprovalPrompt, SshAgentStatus } from '../../../shared/vault-contract'
import { i18n } from '../i18n'

export function canApproveSshAgentApproval(
  request: Pick<SshAgentApprovalPrompt, 'expiresAt' | 'requiresReprompt'>,
  masterPassword: string,
  now = Date.now()
): boolean {
  return request.expiresAt > now && (!request.requiresReprompt || masterPassword.length > 0)
}

export function sshAgentStatusPresentation(
  enabled: boolean,
  status: Pick<SshAgentStatus, 'state'>
): { label: string; variant: 'default' | 'secondary' | 'destructive' } {
  if (!enabled) return { label: i18n._(msg`Disabled`), variant: 'secondary' }
  if (status.state === 'ready') return { label: i18n._(msg`Ready`), variant: 'default' }
  if (status.state === 'starting') return { label: i18n._(msg`Starting`), variant: 'secondary' }
  if (status.state === 'error')
    return { label: i18n._(msg`Action required`), variant: 'destructive' }
  return { label: i18n._(msg`Stopped`), variant: 'secondary' }
}

export {
  isWindowsSshAgentEndpoint,
  sshAgentSocketExportCommand
} from '../../../shared/ssh-agent-command'
