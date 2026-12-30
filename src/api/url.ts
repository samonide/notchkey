const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

export function isNonLocalHttp(serverUrl: string): boolean {
  try {
    const parsed = new URL(serverUrl);
    return parsed.protocol === 'http:' && !LOCAL_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function normalizeServerUrl(raw: string, opts?: { allowHttp?: boolean }): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Enter your server address.');
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('That does not look like a valid server address.');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Server address must use HTTPS.');
  }

  if (
    parsed.protocol === 'http:' &&
    !opts?.allowHttp &&
    !LOCAL_HOSTS.has(parsed.hostname.toLowerCase())
  ) {
    throw new Error('Server address must use HTTPS (plain HTTP is only allowed for localhost).');
  }

  // Strip trailing slash from pathname while preserving any subpath
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`;
}

export function serverOriginPattern(serverUrl: string): string {
  const parsed = new URL(serverUrl);
  // WebExtension match patterns forbid ports and automatically match all ports on the host.
  return `${parsed.protocol}//${parsed.hostname}/*`;
}

export function serverDisplayHost(serverUrl: string): string {
  try {
    return new URL(serverUrl).host;
  } catch {
    return serverUrl;
  }
}
