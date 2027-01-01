// Minimal Chrome MV3 offscreen document used strictly to write or clear clipboard text.
// Zero vault storage access, zero network calls, zero logging of clipboard text.

interface OffscreenWriteMessage {
  target?: unknown;
  type?: unknown;
  text?: unknown;
}

const rt = (globalThis as unknown as {
  chrome?: {
    runtime: {
      id?: string;
      onMessage: {
        addListener(
          cb: (
            message: unknown,
            sender: { id?: string; tab?: unknown },
            sendResponse: (res: { ok: boolean }) => void,
          ) => boolean | void,
        ): void;
      };
    };
  };
}).chrome?.runtime;

function copyText(text: string): boolean {
  const el = document.createElement('textarea');
  const isClear = text === '';
  el.value = isClear ? ' ' : text;
  el.setAttribute('readonly', '');
  el.style.position = 'fixed';
  el.style.top = '-9999px';
  el.style.left = '-9999px';
  document.body.appendChild(el);
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData('text/plain', '');
    e.preventDefault();
  };
  if (isClear) {
    document.addEventListener('copy', onCopy);
  }
  try {
    el.focus();
    el.select();
    el.setSelectionRange(0, el.value.length);
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    if (isClear) {
      document.removeEventListener('copy', onCopy);
    }
    el.value = '';
    el.remove();
  }
}

rt?.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender || sender.id !== rt.id || sender.tab) return false;
  const msg = message as OffscreenWriteMessage | null;
  if (!msg || msg.target !== 'offscreen' || msg.type !== 'clipboardWrite') return false;
  if (typeof msg.text !== 'string') {
    sendResponse({ ok: false });
    return false;
  }
  sendResponse({ ok: copyText(msg.text) });
  return false;
});
