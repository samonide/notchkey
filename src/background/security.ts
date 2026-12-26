// Fail-closed sender check for runtime.onMessage (H4).
// Allows only our own extension ID and known extension pages (whether in a popup or a tab).

const ALLOWED_EXTENSION_PAGES = new Set(['popup.html']);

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
