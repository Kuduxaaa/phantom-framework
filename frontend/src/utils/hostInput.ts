/**
 * The port written in a host or a whole address, or null.
 */
export function portOf(value: string): number | null {
  const text = value.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0] ?? ''
  const port = Number(/(?:^|@)(?:\[[^\]]+\]|[^:@]+):(\d{1,5})$/.exec(text)?.[1] ?? 0)

  return port > 0 && port < 65536 ? port : null
}

/**
 * What a person pastes when asked for a host: often a whole address. The
 * scheme, credentials, port, path and trailing dot are taken off, so
 * `http://127.0.0.1:8098/login` is the host `127.0.0.1`.
 */
export function hostOf(value: string): string {
  const text = value.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0] ?? ''
  const host = text.slice(text.lastIndexOf('@') + 1)

  return (host.startsWith('[') ? host.slice(0, host.indexOf(']') + 1) : host.replace(/:\d*$/, '')).replace(/\.$/, '').toLowerCase()
}
