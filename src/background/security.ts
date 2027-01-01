// Fail-closed sender check for runtime.onMessage (H4).
// Allows only our own extension ID and known extension pages (whether in a popup or a tab).

const ALLOWED_EXTENSION_PAGES = new Set(['popup.html', 'tab.html']);

export interface MessageSenderLike {
  id?: string;
  url?: string;
  tab?: unknown;
}

export function isAllowedSender(
  sender: MessageSenderLike | undefined,
  ownId: string | undefined,
  ownOrigin: string,
): boolean {
  if (!sender || !ownId || !ownOrigin) return false;
  if (sender.id !== ownId) return false;
  if (typeof sender.url !== 'string' || !sender.url.startsWith(ownOrigin)) return false;

  const rest = sender.url.slice(ownOrigin.length);
  const page = rest.split(/[?#]/, 1)[0] ?? '';
  return ALLOWED_EXTENSION_PAGES.has(page);
}

// Fail-closed sender check for the nk-inline content-script port.
// Kept strictly separate from isAllowedSender so popup privileges are never widened.
export interface ContentSenderLike {
  id?: string;
  url?: string;
  origin?: string;
  frameId?: number;
  tab?: { id?: number; url?: string };
}

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

function cleanHttpOrigin(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  if (CONTROL_CHAR_RE.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  u.username = '';
  u.password = '';
  return u.origin;
}

export function isAllowedContentSender(
  sender: ContentSenderLike | undefined,
  ownId: string | undefined,
  tabUrl: string | undefined,
): boolean {
  if (!sender || !ownId) return false;
  if (sender.id !== ownId) return false;
  if (
    !sender.tab ||
    typeof sender.tab.id !== 'number' ||
    !Number.isInteger(sender.tab.id) ||
    sender.tab.id < 0
  ) {
    return false;
  }
  // Top frame only.
  if (sender.frameId !== 0) return false;
  const senderOrigin = cleanHttpOrigin(sender.url);
  const tabOrigin = cleanHttpOrigin(tabUrl);
  if (!senderOrigin || !tabOrigin) return false;
  if (senderOrigin !== tabOrigin) return false;
  if (sender.origin !== undefined) {
    const explicitOrigin = cleanHttpOrigin(sender.origin);
    if (!explicitOrigin || explicitOrigin !== tabOrigin) return false;
  }
  return true;
}
