const DEFAULT_UNIX_SOCKET = '$HOME/.bearwarden-ssh-agent.sock'

/** Safely prepares a shell assignment for the SSH agent endpoint. */
export function sshAgentSocketExportCommand(endpoint: string | undefined): string | undefined {
  const socketPath = endpoint ?? DEFAULT_UNIX_SOCKET
  for (const character of socketPath) {
    const codePoint = character.codePointAt(0)
    if (codePoint !== undefined && (codePoint <= 0x1f || codePoint === 0x7f)) return undefined
  }
  if (endpoint === undefined) return `export SSH_AUTH_SOCK="${DEFAULT_UNIX_SOCKET}"`
  return `export SSH_AUTH_SOCK='${socketPath.replaceAll("'", "'\\''")}'`
}

export function isWindowsSshAgentEndpoint(endpoint: string | undefined): boolean {
  return endpoint?.startsWith('\\\\.\\pipe\\') ?? false
}
