import type { FillDone, FillWarning } from '../types/messages.js';
import type { FillMessage, FillSession } from './fill-session.js';
import { esc } from './home-helpers.js';
import { icon, type IconName } from './icons.js';

/** For the bottom bar. */
export const FILL_DONE: Record<FillDone, string> = {
  filled: 'Filled. Press Enter on the page',
  userStep: 'Username filled, no password field',
  passStep: 'Password filled, no username field',
  noPass: 'Username filled, no password saved',
  noUser: 'Password filled, no username saved',
};
export const NOTHING_FILLED = 'Nothing was filled.';
export const LOGIN_GONE = 'Nothing filled. That login is gone.';
export const HALF_FILLED = 'Only the username was filled.';
export const NOT_KEPT = 'Filled, but the page didn’t keep it.';
/** These have no other place on screen, so they stay in the bottom bar until the next action. */
export const staysInBar = (text: string): boolean =>
  [NOTHING_FILLED, LOGIN_GONE, HALF_FILLED, NOT_KEPT].includes(text);

const WARNING_LINE = {
  http: () => 'This page isn’t secure',
  saved: (to: string) => `Saved for ${to}`,
  dest: (to: string) => `Sends to ${to}`,
  unmatched: (to: string) => `Not saved for ${to}`,
};

/** The whole address, never cut. Port and scheme only when they are the difference. */
export function addressText(to: string, pageUrl: string | null): string {
  if (!URL.canParse(to)) return to; // Only a scheme, such as ftp:
  const a = new URL(to);
  if (!a.hostname) return to; // Also only a scheme, such as mailto:
  if (!pageUrl) return a.host;
  const b = new URL(pageUrl);
  if (a.hostname !== b.hostname) return a.host;
  const port = (u: URL) => u.port || (u.protocol === 'https:' ? '443' : '80');
  const otherScheme = a.protocol !== b.protocol;
  const showPort = port(a) !== port(b) && !(otherScheme && !a.port && !b.port);
  return `${otherScheme ? `${a.protocol}//` : ''}${a.hostname}${showPort ? `:${port(a)}` : ''}`;
}

export interface FillPlace {
  host: string;
  pageUrl: string | null;
  canCopy: boolean;
}

/** What came of the press, under the buttons. */
export function fillMessageHtml(message: FillMessage | null, place: FillPlace): string {
  if (!message) return '';
  const to = (address: string) => `<span class="to">${esc(addressText(address, place.pageUrl))}</span>`;
  const copyIt = place.canCopy ? ' Copy the password instead.' : '';
  const box = (kind: string, ic: IconName, html: string) =>
    `<div class="fill-msg ${kind}" role="alert" id="fill-msg">${icon(ic, 16)}<div>${html}</div></div>`;
  const text = (title: string, rest = '') => `<p><b>${title}</b>${rest}</p>`;
  const calm = (ic: IconName, title: string, rest = '') => box('calm', ic, text(title, rest));

  if (message.kind === 'error') return calm('alert-triangle', esc(message.error));

  if (message.kind === 'warn') {
    const { warn, again } = message;
    const start = again ? 'Still not filled.' : 'Not filled yet.';
    const only = warn.length === 1 ? warn[0]! : null;
    if (only?.k === 'http') {
      return box('', 'alert-triangle', text(`${start} This page isn’t secure.`, 'Your password could be read on the way.'));
    }
    if (only) {
      if (only.k === 'unmatched') {
        return box(
          '',
          'alert-triangle',
          text(
            `${start} This login isn’t saved for ${to(only.to)}.`,
            'Press Fill anyway only if you trust this destination.',
          ),
        );
      }
      const what = only.k === 'saved' ? 'This login is saved for' : 'This form sends to';
      return box('', 'alert-triangle', text(`${start} ${what} ${to(only.to)}`, 'The same site, at another address.'));
    }
    const line = (w: FillWarning) => `<li>${w.k === 'http' ? WARNING_LINE.http() : WARNING_LINE[w.k](to(w.to))}</li>`;
    const check = again ? 'This changed, check again:' : 'Check these first:';
    return box('', 'alert-triangle', `${text(`${start} ${check}`)}<ul>${warn.map(line).join('')}</ul>`);
  }

  switch (message.stop) {
    case 'refused':
      return box('stop', 'ban', text(`Not filled. This form sends to ${to(message.to)}`, `That isn’t ${esc(place.host)}. Be careful with your password here.`));
    case 'tohttp':
      return box('stop', 'ban', text(`Not filled. This form sends to ${to(message.to)}`, 'Without https, your password could be read on the way.'));
    case 'noform':
      return calm('search', 'Nothing filled. No login form found.', `Open the sign-in page and try again.${place.canCopy ? ' If you can see a form, copy the password instead.' : ''}`);
    case 'signup':
      return calm('alert-triangle', 'Nothing filled. This isn’t a login form.', 'It looks like a sign-up or password change.');
    case 'several':
      return calm('alert-triangle', 'Nothing filled. There are several login forms.', 'Click into the one you want, then press Fill again.');
    case 'sealed':
      return calm('search', 'Nothing filled. notchkey can’t reach the form.', `Part of this page is closed off, such as a frame.${copyIt}`);
    case 'blocked':
      return calm('alert-triangle', 'Nothing filled. notchkey can’t fill this page.', copyIt.trim());
    case 'changed':
      return calm('refresh', 'Nothing filled. The page changed.', 'Check the address, then close and reopen notchkey.');
    case 'half':
      return calm('refresh', 'Only the username was filled.', 'The page changed after that. Check the address, then close and reopen notchkey.');
    case 'stale':
      return calm('refresh', 'Nothing filled. This login was just updated.', 'Press Fill again to use the new one.');
    case 'unsaved':
      return calm('alert-triangle', `Nothing filled. No ${message.what} saved in this login.`, 'That’s all this page asks for.');
    case 'gone':
      return calm('alert-triangle', 'Filled, but the page didn’t keep it.', place.canCopy ? 'Copy the password and paste it there.' : 'Try once more, or type it if you know it.');
    case 'locked':
      return ''; // The Locked screen says it
  }
}

export function fillWord(fill: FillSession | null): string {
  if (fill?.done) {
    if (fill.done === 'userStep' || fill.done === 'noPass') return 'Username filled';
    if (fill.done === 'passStep' || fill.done === 'noUser') return 'Password filled';
    return 'Filled';
  }
  if (fill?.busy) return 'Filling…';
  return fill?.message?.kind === 'warn' && !fill.asking ? 'Fill anyway' : 'Fill';
}

/** The master password box inside the coloured top, for Copy and for Fill. */
export function promptHtml(p: {
  error: string;
  reveal: boolean;
  busy: boolean;
  hint: string;
  submit: string;
  peekAct: string;
  cancelAct: string;
}): string {
  const peek = p.reveal ? 'Hide' : 'Show';
  const off = p.busy ? 'disabled' : '';
  return `<form class="detail-reprompt home-reprompt" id="hrf">
          <div>
            <label class="lab" for="hrmp">Master password</label>
            <div class="box ${p.error ? 'bad' : ''}">
              <input id="hrmp" type="${p.reveal ? 'text' : 'password'}" autocomplete="off" aria-describedby="hrmph" ${p.error ? 'aria-invalid="true"' : ''} ${off}>
              <button type="button" class="ib" data-act="${p.peekAct}" aria-label="${peek}" title="${peek}">${icon(p.reveal ? 'eye-off' : 'eye')}</button>
            </div>
            <div id="hrmph">${p.error ? `<p class="hint bad" id="hrmpe" role="alert">${icon('alert-triangle', 15)}${esc(p.error)}</p>` : `<p class="hint">${p.hint}</p>`}</div>
          </div>
          <div class="btns">
            <button type="submit" class="btn solid" ${off}>${p.busy ? 'Checking…' : p.submit}</button>
            <button type="button" class="btn bare" data-act="${p.cancelAct}" ${off}>Cancel</button>
          </div>
        </form>`;
}

export function fillPromptHtml(fill: FillSession): string {
  if (!fill.asking) return '';
  return promptHtml({
    error: fill.askError,
    reveal: fill.reveal,
    busy: fill.busy,
    hint: 'This login asks for it before filling.',
    submit: fill.message?.kind === 'warn' ? 'Fill anyway' : 'Fill',
    peekAct: 'fillPeek',
    cancelAct: 'fillCancel',
  });
}
