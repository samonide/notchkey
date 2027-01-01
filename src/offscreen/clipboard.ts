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

interface MinimalCopyDocument {
  body: { appendChild(el: MinimalCopyElement): void };
  createElement(tag: 'textarea'): MinimalCopyElement;
  addEventListener(type: 'copy', listener: (e: MinimalCopyEvent) => void): void;
  removeEventListener(type: 'copy', listener: (e: MinimalCopyEvent) => void): void;
  execCommand(commandId: 'copy'): boolean;
}

interface MinimalCopyElement {
  value: string;
  style: { position: string; top: string; left: string };
  setAttribute(name: string, value: string): void;
  focus(): void;
  select(): void;
  setSelectionRange(start: number, end: number): void;
  remove(): void;
}

export interface MinimalCopyEvent {
  clipboardData?: { setData(format: string, data: string): void } | null;
  preventDefault(): void;
}

export function copyTextInDocument(text: string, doc: MinimalCopyDocument): boolean {
  const el = doc.createElement('textarea');
  const isClear = text === '';
  el.value = isClear ? ' ' : text;
  el.setAttribute('readonly', '');
  el.style.position = 'fixed';
  el.style.top = '-9999px';
  el.style.left = '-9999px';
  doc.body.appendChild(el);
  const onCopy = (e: MinimalCopyEvent) => {
    e.clipboardData?.setData('text/plain', '');
    e.preventDefault();
  };
  if (isClear) {
    doc.addEventListener('copy', onCopy);
  }
  try {
    el.focus();
    el.select();
    el.setSelectionRange(0, el.value.length);
    return doc.execCommand('copy');
  } catch {
    return false;
  } finally {
    if (isClear) {
      doc.removeEventListener('copy', onCopy);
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
  sendResponse({ ok: copyTextInDocument(msg.text, document as unknown as MinimalCopyDocument) });
  return false;
});
