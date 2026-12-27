import { normalizeServerUrl, serverOriginPattern } from '../api/url.js';
import {
  computeLockAt,
  formatLockReason,
  formatUntilLabel,
  STAY_LABELS,
} from '../lock/state.js';
import { ext } from '../platform/ext.js';
import { clearLocalFallback } from './reset-fallback.js';
import type { BgRequest, BgResponse, PopupStateSnapshot } from '../types/messages.js';
import type { KdfParams, StayDuration, ThemeMode, VaultItemSummary } from '../types/vault.js';
import { icon, type IconName } from './icons.js';
import { plateEdge, tile } from './keycut.js';

const app = document.getElementById('app')!;

type View =
  | 'setup'
  | 'weak'
  | '2fa'
  | 'locked'
  | 'syncing'
  | 'unlocked'
  | 'settings'
  | 'unreadable';

// Pending credentials live ONLY in popup memory while awaiting a 2FA code or weak-KDF confirmation, never in storage.
interface PendingTwoFactor {
  mode: 'connect' | 'unlock';
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
  acceptedWeakKdf?: KdfParams;
}

interface PendingWeakKdf {
  serverUrl: string;
  email: string;
  masterPassword: string;
  stayDuration: StayDuration;
  kdf: KdfParams;
}

const ui = {
  state: null as PopupStateSnapshot | null,
  view: 'setup' as View,
  busy: false,
  reveal: false,
  error: '',
  errorField: '' as '' | 'srv' | 'mp' | 'totp',
  statusMsg: '',
  saveError: '',
  setupDraft: { serverUrl: '', email: '', stayDuration: '12h' as StayDuration },
  unlockStay: '12h' as StayDuration,
  pending2fa: null as PendingTwoFactor | null,
  pendingWeak: null as PendingWeakKdf | null,
  readFailedCount: 0,
  resetArmed: false,
  resetFailed: false,
};

let statusTimer: ReturnType<typeof setTimeout> | null = null;

// Goes up whenever the user leaves a screen. A reply to something started before that is ignored.
let visit = 0;

// The sign-in this page started last. Another notchkey tab has its own.
let signInId = '';

/** Saves a setting. Always ends showing what is really in force, also after leaving Settings. */
async function saveSetting(
  req: Extract<BgRequest, { type: 'setStayDuration' | 'setTheme' }>,
  focus: string,
): Promise<void> {
  ui.saveError = '';
  const started = visit;
  const res = await send(req);
  if (started !== visit || !res.state) return; // Locked or signed out since
  applySnapshot(res.state, true);
  ui.saveError = res.ok ? '' : res.error;
  if (ui.view === 'settings') {
    render(focus);
  } else if (ui.saveError) {
    render();
  } else {
    // Only the lock time can have changed. Leave the list and its scroll position alone.
    const foot = app.querySelector('.foot');
    const act = (document.activeElement as HTMLElement | null)?.dataset?.act;
    const hadFocus = foot?.contains(document.activeElement);
    if (foot) foot.outerHTML = renderFooter(res.state);
    if (hadFocus && act) app.querySelector<HTMLElement>(`.foot [data-act=${act}]`)?.focus();
  }
}

/** The disk message, with what counts now, because the change itself may not. */
function renderSaveError(st: PopupStateSnapshot): string {
  if (!ui.saveError) return '';
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  return `<div class="note tall" role="alert">${icon('alert-triangle')}<p><b>${esc(ui.saveError)}</b>Unlocked until ${esc(until)}.</p></div>`;
}

function leaveScreen(): void {
  visit++;
  ui.busy = false;
  ui.statusMsg = '';
  ui.saveError = '';
  if (statusTimer) clearTimeout(statusTimer);
}

/** For leaving a sign-in screen: the background must not finish what the user backed out of. */
function leaveSignIn(mode: 'connect' | 'unlock'): void {
  const cancelled = ui.busy ? trySend({ type: 'cancelSignIn', mode, signInId }) : null;
  leaveScreen();
  const started = visit;
  void cancelled?.then((res) => {
    // It had just finished, and its data could not be removed
    if (!res || res.ok || started !== visit || !res.state) return;
    applySnapshot(res.state);
    render();
  });
}

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function hostEnd(h: string): string {
  const p = h.split('.');
  const t = p.splice(-2).join('.');
  return `<span class="he"><span class="trunc">${esc(p.join('.'))}</span><span>${p.length ? '.' : ''}${esc(t)}</span></span>`;
}

function applyTheme(theme: ThemeMode | null): void {
  const resolved: ThemeMode =
    theme ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = resolved;
}

function currentTheme(): ThemeMode {
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

function ib(act: string, ic: IconName, label: string, disabled = false): string {
  return `<button type="button" class="ib" data-act="${act}" aria-label="${esc(label)}" title="${esc(label)}" ${disabled ? 'disabled' : ''}>${icon(ic)}</button>`;
}

function staySelect(selected: StayDuration): string {
  const options = (Object.entries(STAY_LABELS) as [StayDuration, string][])
    .map(([k, v]) => `<option value="${k}" ${k === selected ? 'selected' : ''}>${esc(v)}</option>`)
    .join('');
  return `<span class="sel"><select id="stay" aria-label="Stay unlocked for">${options}</select>${icon('chevron-down', 15)}</span>`;
}

function stayHintText(duration: StayDuration): string {
  if (duration === 'browser') {
    return 'You’ll be asked again next time you open the browser.';
  }
  const lockAt = computeLockAt(duration);
  return `You won’t be asked again until ${formatUntilLabel(duration, lockAt)}.`;
}

function formatSyncClock(ts: number | null): string {
  if (!ts) return '';
  const d = new Date(ts);
  const time = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === new Date().toDateString()) return time;
  return `${d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}, ${time}`;
}

function renderFooter(st: PopupStateSnapshot): string {
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  const syncLabel = st.offline
    ? 'Server unreachable. Try again'
    : st.syncing
      ? 'Syncing'
      : st.syncedAt
        ? `Sync now. Last synced ${formatSyncClock(st.syncedAt)}`
        : 'Sync now';

  const left = ui.statusMsg
    ? `<div class="msg ok" role="status">${icon('check', 16)}<span class="trunc">${esc(ui.statusMsg)}</span></div>`
    : `<button type="button" class="msg" data-act="lock" title="Lock now">${icon('lock-open', 16)}<span class="trunc">Unlocked until ${esc(until)}</span></button>`;

  return `<footer class="foot">${left}${st.needsSignIn ? '' : `<span class="${st.syncing ? 'spin' : ''}">${ib('sync', st.offline ? 'cloud-off' : 'refresh', syncLabel, st.syncing)}</span>`}${ib('settings', 'settings', 'Settings')}</footer>`;
}

function renderItemTile(item: VaultItemSummary): string {
  if (item.error) {
    return tile('', '', { blank: true, glyph: 'alert-triangle' });
  }
  if (item.type === 2) {
    return tile(item.host || item.name, '', { glyph: 'note' });
  }
  if (item.type === 3) {
    return tile(item.host || item.name, '', { glyph: 'credit-card' });
  }
  const letter = (item.name.trim()[0] || '?').toUpperCase();
  return tile(item.host || item.name, esc(letter));
}

function renderSetup(): string {
  const badSrv = ui.errorField === 'srv' && Boolean(ui.error);
  const badMp = ui.errorField === 'mp' && Boolean(ui.error);
  const otherErr = ui.error && !badSrv && !badMp;
  return `<section class="plate hue own gate" style="padding-bottom:12px">
    <h1 style="margin:4px 0 4px;font-size:28px">Connect your server</h1>
    <p class="soft">notchkey talks only to the address you enter here.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <form class="gform" id="sf" style="padding-top:34px" novalidate>
    <div>
      <label class="lab" for="srv">Server address</label>
      <div class="box ${badSrv ? 'bad' : ''}">
        <input id="srv" type="url" value="${esc(ui.setupDraft.serverUrl)}" placeholder="https://vault.example.com" autocomplete="off" spellcheck="false" ${badSrv ? 'aria-invalid="true" aria-describedby="srve"' : ''}>
      </div>
      ${badSrv ? `<p class="hint bad" id="srve" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    <label class="fld">
      <span>Email</span>
      <div class="box">
        <input id="em" type="email" value="${esc(ui.setupDraft.email)}" placeholder="you@example.com" autocomplete="off" spellcheck="false">
      </div>
    </label>
    <div>
      <label class="lab" for="mp">Master password</label>
      <div class="box ${badMp ? 'bad' : ''}">
        <input id="mp" type="${ui.reveal ? 'text' : 'password'}" autocomplete="off" ${badMp ? 'aria-invalid="true" aria-describedby="mpe"' : ''}>
        ${ib('reveal', ui.reveal ? 'eye-off' : 'eye', ui.reveal ? 'Hide' : 'Show')}
      </div>
      ${badMp ? `<p class="hint bad" id="mpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    <div class="stay"><span>Stay unlocked for</span>${staySelect(ui.setupDraft.stayDuration)}</div>
    ${otherErr ? `<p class="hint bad" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Connecting…' : 'Connect and unlock'}</button>
  </form>`;
}

function renderWeakProtection(): string {
  let host = ui.pendingWeak?.serverUrl || '';
  try {
    host = new URL(host).host;
  } catch {
    host = host.replace(/^https?:\/\//, '').replace(/\/.*/, '');
  }
  return `<section class="plate hue own gate" style="padding-bottom:12px">
    <h1 id="wt" style="margin:4px 0 6px;font-size:28px">Weaker password protection</h1>
    <p class="soft">Stopped before signing in. No password was sent.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="gform weak" role="group" aria-labelledby="wt">
    <p id="wd"><b class="he" title="${esc(host)}">${hostEnd(host)}</b>This server protects your master password less than is recommended today. That makes it easier to guess if someone gets into the server.</p>
    <div class="opts">
      <div class="case"><b>Older account</b>The usual reason. Continue, then strengthen it in your server’s web vault: Settings, Security, Keys.</div>
      <div class="case"><b>New account, or not your server</b>Go back, check the address, and ask whoever runs it.</div>
    </div>
    <div class="acts2">
      <button type="button" class="btn solid wide" data-act="weakback" aria-describedby="wd" ${ui.busy ? 'disabled' : ''}>Go back<span class="key">↵</span></button>
      <button type="button" class="btn quiet wide" data-act="weakgo" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Connecting…' : 'Continue anyway'}</button>
    </div>
  </div>`;
}

function renderTwoFactor(): string {
  const email = ui.pending2fa?.email || ui.state?.email || '';
  let host = ui.state?.serverHost || '';
  if (ui.pending2fa?.serverUrl) {
    try {
      host = new URL(ui.pending2fa.serverUrl).host;
    } catch {
      host = ui.pending2fa.serverUrl;
    }
  }
  const badTotp = ui.errorField === 'totp' && Boolean(ui.error);
  return `<section class="plate hue own gate">
    <div class="who">
      ${tile('v', '', { own: true, size: 30, inverted: true })}
      <div style="min-width:0;line-height:1.3">
        <div class="trunc" style="font-weight:600">${esc(email)}</div>
        <div class="trunc soft" style="font-size:13px">${esc(host)}</div>
      </div>
    </div>
    <h1 style="margin-top:44px;display:flex;align-items:center;gap:11px">${icon('lock', 32)}Two-step code</h1>
    <p class="soft" style="font-size:15px;padding-bottom:12px">Enter the 6-digit code from your authenticator app.</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  <form class="gform" id="tf" novalidate>
    <div>
      <label class="lab" for="totp">Authenticator code</label>
      <div class="box ${badTotp ? 'bad' : ''}">
        <input id="totp" class="mono num" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="8" ${badTotp ? 'aria-invalid="true" aria-describedby="tpe"' : ''}>
      </div>
      ${badTotp ? `<p class="hint bad" id="tpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
      ${ui.error && !badTotp ? `<p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>` : ''}
    </div>
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Checking…' : 'Verify and unlock'}<span class="key">↵</span></button>
    <div style="margin-top:auto" class="fine">
      <button type="button" class="link" data-act="cancel2fa">Back</button>
    </div>
  </form>`;
}

function renderLocked(st: PopupStateSnapshot): string {
  const reasonText = formatLockReason(st.lockReason);
  const badMp = Boolean(ui.error) && ui.errorField === 'mp';
  const body = st.signOutNote
    ? `<div class="gform">
    <p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error || st.signOutNote)}</p>
    <button class="btn solid wide" type="button" data-act="switchAccount" ${ui.busy ? 'disabled' : ''}>Sign out again</button>
  </div>`
    : `<form class="gform" id="uf" novalidate>
    <div>
      <label class="lab" for="mp">Master password</label>
      <div class="box ${badMp ? 'bad' : ''}">
        <input id="mp" type="${ui.reveal ? 'text' : 'password'}" autocomplete="off" ${badMp ? 'aria-invalid="true" aria-describedby="mpe"' : ''}>
        ${ib('reveal', ui.reveal ? 'eye-off' : 'eye', ui.reveal ? 'Hide' : 'Show')}
      </div>
      ${
        badMp
          ? `<p class="hint bad" id="mpe" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
          : ui.error
            ? `<p class="hint" role="alert">${icon('alert-triangle', 15)}${esc(ui.error)}</p>`
            : st.offline
              ? `<p class="hint">${icon('cloud-off', 15)}Server unreachable. You can still unlock.</p>`
              : ''
      }
    </div>
    <button class="btn solid wide" type="submit" ${ui.busy ? 'disabled' : ''}>${ui.busy ? 'Unlocking…' : 'Unlock'}<span class="key">↵</span></button>
    <div class="stay"><span>Stay unlocked for</span>${staySelect(ui.unlockStay)}</div>
    <p class="fine" style="margin-top:-10px" id="untl">${esc(stayHintText(ui.unlockStay))}</p>
    <div style="margin-top:auto" class="fine">
      <button type="button" class="link" data-act="switchAccount">Use another account or server</button>
    </div>
  </form>`;
  return `<section class="plate hue own gate">
    ${
      st.email || st.serverHost
        ? `<div class="who">
      ${tile('v', '', { own: true, size: 30, inverted: true })}
      <div style="min-width:0;line-height:1.3">
        <div class="trunc" style="font-weight:600">${esc(st.email || '')}</div>
        <div class="trunc soft" style="font-size:13px">${esc(st.serverHost || '')}</div>
      </div>
    </div>`
        : ''
    }
    <h1 style="margin-top:${st.email || st.serverHost ? '44px' : '16px'};display:flex;align-items:center;gap:11px">${icon('lock', 32)}${!st.email && st.signOutNote ? 'Sign-out unfinished' : 'Locked'}</h1>
    <p class="soft" style="font-size:15px;padding-bottom:12px" id="lock-reason">${esc(reasonText)}</p>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${body}`;
}

function renderServerNote(st: PopupStateSnapshot, vaultText: string): string {
  const note = st.serverNote;
  const refused = note?.kind === 'refused';
  let title = 'The sync didn’t finish';
  if (refused) title = 'The server refused the sign-in';
  else if (note?.kind === 'problem') title = note.message;
  else if (note) title = `Can’t reach ${st.serverHost || ''}`;
  // The message for an unknown refusal starts with the title
  const reason = refused ? note.message.replace(`${title}. `, '') : '';
  // Signing in again needs the master password, so it goes through the lock screen
  const button = st.needsSignIn
    ? '<button type="button" class="btn" data-act="lock">Sign in again</button>'
    : '<button type="button" class="btn" data-act="sync">Try again</button>';
  return `<div class="note${note?.kind === 'offline' ? '' : ' tall'}" role="status">${icon(note?.kind === 'offline' ? 'cloud-off' : refused ? 'ban' : 'alert-triangle')}<p><b>${esc(title)}</b>${reason ? `${esc(reason)}<br>` : ''}${esc(vaultText)}</p>${button}</div>`;
}

function renderFirstSyncFailed(st: PopupStateSnapshot): string {
  const note = st.serverNote;
  const host = `<b>${esc(st.serverHost || '')}</b>`;
  let title = 'Download interrupted';
  let body = `Your vault didn’t finish downloading from ${host}.`;
  if (note?.kind === 'offline') {
    title = 'Can’t reach your server';
    body = `You’re signed in, but ${host} stopped answering before your vault arrived. Check your connection, or your VPN.`;
  } else if (note) {
    title = note.kind === 'refused' ? 'The server refused the sign-in' : 'Couldn’t get your vault';
    body = esc(note.message.replace(`${title}. `, ''));
  }
  const button = st.needsSignIn
    ? '<button type="button" class="btn solid" data-act="lock" aria-describedby="fsd">Sign in again</button>'
    : `<button type="button" class="btn solid" data-act="sync" aria-describedby="fsd">${icon('refresh', 16)}Try again</button>`;
  return `<div class="scroll under">
    <div class="empty" role="group" aria-labelledby="fst">
      <h2 id="fst">${title}</h2>
      <p id="fsd">${body}</p>
      <div class="btns">${button}</div>
    </div>
  </div>`;
}

function renderSyncing(st: PopupStateSnapshot): string {
  const widths = [62, 48, 80, 55, 70, 44, 66];
  const skeletons = widths
    .map(
      (w) =>
        `<div class="sk">${tile('', '', { blank: true })}<span><u style="width:${w * 1.6}px"></u><u style="width:${w * 2.3}px;margin-top:7px;opacity:.55"></u></span></div>`,
    )
    .join('');
  return `<section class="plate hue own">
    <div class="top" style="min-height:40px">
      <span style="font-size:17px;font-weight:700">notchkey</span>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${renderSaveError(st)}
  ${
    st.syncing
      ? `<div class="scroll under">
    <div style="padding:14px 18px 8px;font-weight:600" role="status">Getting your vault from ${esc(st.serverHost || '')}</div>
    <div class="rows" aria-hidden="true">${skeletons}</div>
  </div>`
      : renderFirstSyncFailed(st)
  }
  ${renderFooter(st)}`;
}

function renderUnlocked(st: PopupStateSnapshot): string {
  const count = st.items.length;
  const syncBanner = st.serverNote
    ? renderServerNote(
        st,
        `Your logins still work.${st.syncedAt ? ` Last synced ${formatSyncClock(st.syncedAt)}.` : ''}`,
      )
    : '';

  const keyBanner = st.keyRotationWarning
    ? `<div class="note" role="status">${icon('alert-triangle')}<p><b>Your vault key changed on the server</b>Still using the last key checked here. If you changed it, sign out and connect again.</p><button type="button" class="btn" data-act="settings">Settings</button></div>`
    : '';

  const body =
    count === 0
      ? `<div class="empty">
          <h2>Your vault is empty</h2>
          <p>No items were found on ${esc(st.serverHost || 'your server')} yet.</p>
          ${st.needsSignIn ? '' : `<div class="btns"><button type="button" class="btn quiet" data-act="sync">${icon('refresh', 16)}Sync now</button></div>`}
        </div>`
      : `<div class="rows">${st.items
          .map(
            (item) =>
              `<div class="row" data-item-id="${esc(item.id)}"><div class="open" style="cursor:default">${renderItemTile(item)}<span class="tx"><span class="nm trunc" style="display:block">${esc(item.name)}</span><span class="us trunc" style="display:block${item.error ? ';color:var(--bad)' : ''}">${esc(item.username || item.host)}</span></span></div></div>`,
          )
          .join('')}</div>`;

  return `<section class="plate hue own">
    <div class="top" style="min-height:40px;justify-content:space-between">
      <span style="font-size:17px;font-weight:700">notchkey</span>
      <span class="soft num" style="font-size:13px">${count.toLocaleString('en')} ${count === 1 ? 'item' : 'items'}</span>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${renderSaveError(st)}
  ${syncBanner}
  ${keyBanner}
  <div class="scroll under" id="list">${body}</div>
  ${renderFooter(st)}`;
}

function renderSettings(st: PopupStateSnapshot): string {
  const theme = currentTheme();
  const until = formatUntilLabel(st.stayDuration, st.lockAt);
  return `<section class="plate hue own" style="padding-bottom:10px">
    <div class="dh">
      ${ib('back', 'arrow-left', 'Back (Esc)')}
      <h1 style="font-size:19px;font-weight:700;padding-left:9px;letter-spacing:-.015em">Settings</h1>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  ${renderSaveError(st)}
  <div class="scroll">
    <div class="form" style="gap:0;padding-top:30px">
      <div class="opt" style="min-height:56px">
        <span class="g">Stay unlocked for<small>${st.stayDuration === 'browser' ? '' : `Until ${esc(until)}`}</small></span>
        ${staySelect(st.stayDuration)}
      </div>
      <div class="opt" style="min-height:56px">
        <span class="g">Look</span>
        <span class="sel">
          <select id="theme" aria-label="Look">
            <option value="light" ${theme === 'light' ? 'selected' : ''}>Light</option>
            <option value="dark" ${theme === 'dark' ? 'selected' : ''}>Dark</option>
          </select>
          ${icon('chevron-down', 15)}
        </span>
      </div>
      <div class="opt" style="min-height:56px">
        <span class="g trunc">${esc(st.email || '')}<small>${esc(st.serverHost || '')}</small></span>
        <button type="button" class="btn bare danger" data-act="signOut">Sign out</button>
      </div>
    </div>
  </div>
  ${renderFooter(st)}`;
}

function renderUnreadable(): string {
  let extra = '';
  if (ui.readFailedCount >= 2) {
    if (ui.resetFailed) {
      extra = `<p class="fine" role="alert" style="margin-top:16px">${esc(ui.error || 'notchkey couldn’t clear its data on this computer. Remove and add the extension in your browser to start fresh. Your vault on the server isn’t touched.')}</p>`;
    } else if (ui.resetArmed) {
      extra = `<p class="fine" role="alert" style="margin-top:16px">This removes notchkey’s saved data on this computer only. Your vault on the server isn’t touched.</p>
      <div class="btns" style="margin-top:10px">
        <button type="button" class="btn" data-act="confirmReset" ${ui.busy ? 'disabled' : ''}>Remove data on this computer</button>
        <button type="button" class="link" data-act="cancelReset" ${ui.busy ? 'disabled' : ''}>Cancel</button>
      </div>`;
    } else {
      extra = `<p class="fine" style="margin-top:16px">Still not working? You can clear notchkey’s data on this computer only. Your vault on the server isn’t touched.</p>
      <div class="btns" style="margin-top:8px">
        <button type="button" class="link" data-act="armReset" ${ui.busy ? 'disabled' : ''}>Reset notchkey on this computer</button>
      </div>`;
    }
  }
  return `<section class="plate hue own">
    <div class="top" style="min-height:40px">
      <span style="font-size:17px;font-weight:700">notchkey</span>
    </div>
    ${plateEdge('', 400, { own: true })}
  </section>
  <div class="scroll under">
    <div class="empty" role="alert" aria-labelledby="urt">
      <h2 id="urt">notchkey can’t read its saved data</h2>
      <p id="urd">${esc(ui.error && !ui.resetFailed ? ui.error : 'Free up some disk space, then restart your browser.')}</p>
      <div class="btns">
        <button type="button" class="btn solid" data-act="retryInit" aria-describedby="urd" ${ui.busy ? 'disabled' : ''}>${icon('refresh', 16)}${ui.busy ? 'Checking…' : 'Try again'}</button>
      </div>
      ${extra}
    </div>
  </div>`;
}

function render(focusSelector?: string | null): void {
  const st = ui.state;
  if (!st && ui.view !== 'unreadable') return;

  let html = '';
  if (ui.view === 'unreadable') html = renderUnreadable();
  else if (ui.view === 'setup') html = renderSetup();
  else if (ui.view === 'weak') html = renderWeakProtection();
  else if (ui.view === '2fa') html = renderTwoFactor();
  else if (ui.view === 'locked') html = renderLocked(st!);
  else if (ui.view === 'syncing') html = renderSyncing(st!);
  else if (ui.view === 'settings') html = renderSettings(st!);
  else html = renderUnlocked(st!);

  app.innerHTML = html;

  if (focusSelector === null) return;
  const defaultFocus: Record<View, string> = {
    setup: '#srv',
    weak: '[data-act=weakback]',
    '2fa': '#totp',
    locked: st?.signOutNote ? '[data-act=switchAccount]' : '#mp',
    syncing: '.empty .btn',
    unlocked: '',
    settings: '[data-act=back]',
    unreadable: '[data-act=retryInit]',
  };
  const sel = focusSelector || defaultFocus[ui.view];
  // Falls back to the page itself while the button is disabled, so focus is never lost
  const target = (sel && app.querySelector<HTMLElement>(`${sel}:not(:disabled)`)) || app;
  target.focus({ preventScroll: true });
}

function flashStatus(msg: string, refocusSelector?: string): void {
  ui.statusMsg = msg;
  if (statusTimer) clearTimeout(statusTimer);
  render(refocusSelector ?? null);
  statusTimer = setTimeout(() => {
    const activeAct = (document.activeElement as HTMLElement | null)?.dataset?.act;
    ui.statusMsg = '';
    render(activeAct ? `[data-act=${activeAct}]` : (refocusSelector ?? null));
  }, 1800);
}

// Null when no answer came, for example because the browser stopped the background part. The message
// then rejects (seen in Chrome and Firefox), and an empty reply means the same.
async function trySend(req: BgRequest): Promise<BgResponse | null> {
  try {
    return (await ext.runtime.sendMessage<BgResponse | undefined>(req)) ?? null;
  } catch {
    return null;
  }
}

async function send(req: BgRequest): Promise<BgResponse> {
  if (req.type === 'connect' || req.type === 'unlock') {
    signInId = crypto.randomUUID();
    req = { ...req, signInId };
  }
  const res = await trySend(req);
  if (res) return res;
  // Interrupted: asking again starts the background part, which knows the true state.
  const state = (await trySend({ type: 'getState' }))?.state;
  const unfinished =
    req.type === 'sync' ||
    (req.type === 'connect' && state?.screen === 'setup') ||
    (req.type === 'unlock' && state?.screen === 'locked');
  if (state && !unfinished) return { ok: true, state };
  return {
    ok: false,
    error:
      req.type === 'unlock'
        ? 'Unlocking was interrupted. Try again.'
        : 'That was interrupted before it finished. Try again.',
    errorCode: 'interrupted',
    state: state ?? (ui.state ? { ...ui.state, syncing: false } : undefined),
  };
}

function applySnapshot(st: PopupStateSnapshot, keepView = false): void {
  ui.state = st;
  ui.unlockStay = st.stayDuration;
  applyTheme(st.theme);
  if (!keepView) {
    ui.view = st.screen;
  }
}

async function ensureHostPermission(serverUrl: string): Promise<boolean> {
  const origin = serverOriginPattern(serverUrl);
  try {
    const has = await ext.permissions.contains({ origins: [origin] });
    if (has) return true;
    return await ext.permissions.request({ origins: [origin] });
  } catch {
    return false;
  }
}

async function triggerInitialSync(): Promise<void> {
  if (ui.state?.needsSignIn) return; // Nothing to sync with until the password is entered
  if (ui.state) {
    ui.state = { ...ui.state, syncing: true };
    render();
  }
  const started = visit;
  const res = await send({ type: 'sync' });
  if (started !== visit) return;
  if (res.ok) {
    applySnapshot(res.state);
    render();
  } else if (res.state) {
    applySnapshot(res.state);
    render();
  }
}

async function handleSetupSubmit(): Promise<void> {
  const srvInput = document.getElementById('srv') as HTMLInputElement | null;
  const emInput = document.getElementById('em') as HTMLInputElement | null;
  const mpInput = document.getElementById('mp') as HTMLInputElement | null;
  const stayInput = document.getElementById('stay') as HTMLSelectElement | null;

  const rawServer = srvInput?.value ?? '';
  const email = emInput?.value ?? '';
  const masterPassword = mpInput?.value ?? '';
  const stayDuration = (stayInput?.value as StayDuration) || '12h';

  ui.setupDraft = { serverUrl: rawServer, email, stayDuration };
  ui.error = '';
  ui.errorField = '';

  let normalizedUrl: string;
  try {
    normalizedUrl = normalizeServerUrl(rawServer);
  } catch (err) {
    ui.error = err instanceof Error ? err.message : 'Enter a valid HTTPS server address.';
    ui.errorField = 'srv';
    render('#srv');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
    return;
  }

  // Request per-server host permission inside the user gesture before any network call.
  const granted = await ensureHostPermission(normalizedUrl);
  if (!granted) {
    ui.error = 'Permission to connect to that server was not granted.';
    ui.errorField = 'srv';
    render('#srv');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
    return;
  }

  const started = visit;
  ui.busy = true;
  render(null);
  const busyMp = document.getElementById('mp') as HTMLInputElement | null;
  if (busyMp) busyMp.value = masterPassword;

  const res = await send({
    type: 'connect',
    serverUrl: normalizedUrl,
    email,
    masterPassword,
    stayDuration,
  });
  if (started !== visit) return;
  ui.busy = false;

  if (res.ok) {
    ui.pending2fa = null;
    ui.pendingWeak = null;
    ui.reveal = false;
    applySnapshot(res.state);
    render();
    if (res.state.screen === 'syncing') {
      void triggerInitialSync();
    }
    return;
  }

  if (res.errorCode === 'weak_kdf' && res.weakKdf) {
    ui.pendingWeak = {
      serverUrl: normalizedUrl,
      email,
      masterPassword,
      stayDuration,
      kdf: res.weakKdf,
    };
    ui.view = 'weak';
    ui.error = '';
    ui.errorField = '';
    render('[data-act=weakback]');
    return;
  }

  if (res.errorCode === '2fa_required') {
    ui.pending2fa = {
      mode: 'connect',
      serverUrl: normalizedUrl,
      email,
      masterPassword,
      stayDuration,
    };
    ui.view = '2fa';
    ui.error = '';
    ui.errorField = '';
    render('#totp');
    return;
  }

  ui.error = res.error;
  ui.errorField =
    res.errorCode === 'invalid_url' || res.errorCode === 'network'
      ? 'srv'
      : res.errorCode === 'auth'
        ? 'mp'
        : '';
  render(ui.errorField === 'srv' ? '#srv' : '#mp');
  // D4: keep master password in the field on non-auth setup errors (field only, never storage).
  if (res.errorCode !== 'auth') {
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
  }
}

async function handleUnlockSubmit(): Promise<void> {
  const mpInput = document.getElementById('mp') as HTMLInputElement | null;
  const stayInput = document.getElementById('stay') as HTMLSelectElement | null;
  const masterPassword = mpInput?.value ?? '';
  const stayDuration = (stayInput?.value as StayDuration) || ui.unlockStay;
  ui.unlockStay = stayDuration;
  ui.error = '';
  ui.errorField = '';
  const started = visit;
  ui.busy = true;
  render(null);

  const res = await send({
    type: 'unlock',
    masterPassword,
    stayDuration,
  });
  if (started !== visit) return;
  ui.busy = false;

  if (res.ok) {
    ui.pending2fa = null;
    ui.reveal = false;
    applySnapshot(res.state);
    render();
    if (res.state.screen === 'syncing') {
      void triggerInitialSync();
    }
    return;
  }

  if (res.errorCode === '2fa_required' && ui.state) {
    ui.pending2fa = {
      mode: 'unlock',
      serverUrl: ui.state.serverUrl || '',
      email: ui.state.email || '',
      masterPassword,
      stayDuration,
    };
    ui.view = '2fa';
    ui.error = '';
    ui.errorField = '';
    render('#totp');
    return;
  }

  if (res.state) applySnapshot(res.state);
  // D8: when session ended during unlock, the Locked plate already explains it; do not repeat or turn field red.
  if (res.errorCode === 'session_ended') {
    ui.error = '';
    ui.errorField = '';
  } else {
    ui.error = res.error;
    ui.errorField = res.errorCode === 'auth' ? 'mp' : '';
  }
  render('#mp');
  // Keep the password in the field (nowhere else) when it wasn't the problem.
  if (ui.view === 'locked' && res.errorCode !== 'auth' && res.errorCode !== 'session_ended') {
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = masterPassword;
  }
}

async function handleTwoFactorSubmit(): Promise<void> {
  const pending = ui.pending2fa;
  if (!pending) return;
  const codeInput = document.getElementById('totp') as HTMLInputElement | null;
  const code = codeInput?.value.trim() ?? '';
  if (!code) {
    ui.error = 'Enter the 6-digit code from your authenticator app.';
    ui.errorField = 'totp';
    render('#totp');
    return;
  }

  const started = visit;
  ui.busy = true;
  ui.error = '';
  render(null);

  const res =
    pending.mode === 'connect'
      ? await send({
          type: 'connect',
          serverUrl: pending.serverUrl,
          email: pending.email,
          masterPassword: pending.masterPassword,
          stayDuration: pending.stayDuration,
          twoFactorCode: code,
          acceptedWeakKdf: pending.acceptedWeakKdf,
        })
      : await send({
          type: 'unlock',
          masterPassword: pending.masterPassword,
          stayDuration: pending.stayDuration,
          twoFactorCode: code,
        });

  if (started !== visit) return;
  ui.busy = false;

  if (res.ok) {
    ui.pending2fa = null;
    ui.pendingWeak = null;
    ui.reveal = false;
    applySnapshot(res.state);
    render();
    if (res.state.screen === 'syncing') {
      void triggerInitialSync();
    }
    return;
  }

  // R8: if server KDF weakened during 2FA, switch to the weaker protection screen.
  if (res.errorCode === 'weak_kdf' && res.weakKdf) {
    ui.pendingWeak = {
      serverUrl: pending.serverUrl,
      email: pending.email,
      masterPassword: pending.masterPassword,
      stayDuration: pending.stayDuration,
      kdf: res.weakKdf,
    };
    ui.pending2fa = null;
    ui.view = 'weak';
    ui.error = '';
    ui.errorField = '';
    render('[data-act=weakback]');
    return;
  }

  ui.error = res.error;
  ui.errorField = res.errorCode === 'auth' ? 'totp' : '';
  render('#totp');
}

app.addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.target as HTMLFormElement;
  if (form.id === 'sf') void handleSetupSubmit();
  else if (form.id === 'uf') void handleUnlockSubmit();
  else if (form.id === 'tf') void handleTwoFactorSubmit();
});

app.addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>('[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;

  if (act === 'retryInit') {
    void loadInitialState();
    return;
  }

  if (act === 'armReset') {
    ui.resetArmed = true;
    render('[data-act=cancelReset]');
    return;
  }

  if (act === 'cancelReset') {
    ui.resetArmed = false;
    render('[data-act=armReset]');
    return;
  }

  if (act === 'confirmReset') {
    void handleLocalReset();
    return;
  }

  if (act === 'reveal') {
    const mpEl = document.getElementById('mp') as HTMLInputElement | null;
    const srvEl = document.getElementById('srv') as HTMLInputElement | null;
    const emEl = document.getElementById('em') as HTMLInputElement | null;
    const mpVal = mpEl?.value ?? '';
    if (srvEl) ui.setupDraft.serverUrl = srvEl.value;
    if (emEl) ui.setupDraft.email = emEl.value;
    ui.reveal = !ui.reveal;
    render('[data-act=reveal]');
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = mpVal;
    return;
  }

  if (act === 'lock') {
    leaveScreen();
    void send({ type: 'lock' }).then((res) => {
      if (res.ok) {
        ui.error = '';
        ui.saveError = '';
        ui.reveal = false;
        applySnapshot(res.state);
        render();
      } else {
        ui.saveError = res.error;
        render('[data-act=lock]');
      }
    });
    return;
  }

  if (act === 'sync') {
    ui.saveError = '';
    ui.statusMsg = ''; // "Up to date" may still show from the sync before
    if (ui.state) {
      ui.state = { ...ui.state, syncing: true };
      render('[data-act=sync]');
    }
    const started = visit;
    void send({ type: 'sync' }).then((res) => {
      if (started !== visit) return;
      if (res.ok) {
        applySnapshot(res.state, ui.view === 'settings');
        if (!res.state.serverNote) flashStatus('Up to date', '[data-act=sync]');
        else render('[data-act=sync]');
      } else if (res.state) {
        applySnapshot(res.state);
        render();
      }
    });
    return;
  }

  if (act === 'settings') {
    ui.saveError = '';
    ui.view = 'settings';
    render();
    return;
  }

  if (act === 'back') {
    ui.view = ui.state?.screen || 'unlocked';
    render();
    return;
  }

  if (act === 'cancel2fa') {
    goBackFromTwoFactor();
    return;
  }

  if (act === 'weakback') {
    goBackFromWeak();
    return;
  }

  if (act === 'weakgo') {
    void continueFromWeak();
    return;
  }

  if (act === 'switchAccount' || act === 'signOut') {
    leaveScreen();
    void send({ type: 'signOut' }).then((res) => {
      if (!res.ok) {
        if (res.state) {
          // The data could not be removed. The Locked screen says so.
          ui.error = '';
          ui.saveError = '';
          applySnapshot(res.state);
          render('[data-act=switchAccount]');
        } else {
          ui.error = res.error;
          ui.saveError = res.error;
          render(act === 'signOut' ? '[data-act=signOut]' : '[data-act=switchAccount]');
        }
      } else {
        ui.pending2fa = null;
        ui.pendingWeak = null;
        ui.error = '';
        ui.errorField = '';
        ui.saveError = '';
        ui.reveal = false;
        ui.setupDraft = { serverUrl: '', email: '', stayDuration: '12h' };
        applySnapshot(res.state);
        render();
      }
    });
  }
});

function goBackFromTwoFactor(): void {
  const mode = ui.pending2fa?.mode ?? 'connect';
  leaveSignIn(mode);
  ui.pending2fa = null;
  ui.error = '';
  ui.errorField = '';
  ui.view = mode === 'unlock' ? 'locked' : 'setup';
  render();
}

function goBackFromWeak(): void {
  leaveSignIn('connect');
  const savedPw = ui.pendingWeak?.masterPassword ?? '';
  ui.pendingWeak = null;
  ui.error = '';
  ui.errorField = '';
  ui.view = 'setup';
  render('#srv');
  const nextMp = document.getElementById('mp') as HTMLInputElement | null;
  if (nextMp) nextMp.value = savedPw;
}

async function continueFromWeak(): Promise<void> {
  const pending = ui.pendingWeak;
  if (!pending || ui.busy) return;
  const started = visit;
  ui.busy = true;
  render(null);

  const res = await send({
    type: 'connect',
    serverUrl: pending.serverUrl,
    email: pending.email,
    masterPassword: pending.masterPassword,
    stayDuration: pending.stayDuration,
    acceptedWeakKdf: pending.kdf,
  });
  if (started !== visit) return;
  ui.busy = false;

  if (res.ok) {
    ui.pendingWeak = null;
    ui.pending2fa = null;
    ui.reveal = false;
    applySnapshot(res.state);
    render();
    if (res.state.screen === 'syncing') {
      void triggerInitialSync();
    }
    return;
  }

  if (res.errorCode === 'weak_kdf' && res.weakKdf) {
    ui.pendingWeak = { ...pending, kdf: res.weakKdf };
    ui.view = 'weak';
    render('[data-act=weakback]');
    return;
  }

  if (res.errorCode === '2fa_required') {
    ui.pending2fa = {
      mode: 'connect',
      serverUrl: pending.serverUrl,
      email: pending.email,
      masterPassword: pending.masterPassword,
      stayDuration: pending.stayDuration,
      acceptedWeakKdf: pending.kdf,
    };
    ui.pendingWeak = null;
    ui.view = '2fa';
    ui.error = '';
    ui.errorField = '';
    render('#totp');
    return;
  }

  const savedPw = pending.masterPassword;
  ui.pendingWeak = null;
  ui.view = 'setup';
  ui.error = res.error;
  ui.errorField =
    res.errorCode === 'invalid_url' || res.errorCode === 'network'
      ? 'srv'
      : res.errorCode === 'auth'
        ? 'mp'
        : '';
  render(ui.errorField === 'srv' ? '#srv' : '#mp');
  if (res.errorCode !== 'auth') {
    const nextMp = document.getElementById('mp') as HTMLInputElement | null;
    if (nextMp) nextMp.value = savedPw;
  }
}

app.addEventListener('change', (e) => {
  const el = e.target as HTMLSelectElement;
  if (el.id === 'stay') {
    const nextStay = el.value as StayDuration;
    if (ui.view === 'setup') {
      ui.setupDraft.stayDuration = nextStay;
    } else if (ui.view === 'locked') {
      ui.unlockStay = nextStay;
      const hint = document.getElementById('untl');
      if (hint) hint.textContent = stayHintText(nextStay);
    } else if (ui.view === 'settings') {
      void saveSetting({ type: 'setStayDuration', stayDuration: nextStay }, '#stay');
    }
  } else if (el.id === 'theme') {
    const nextTheme = el.value as ThemeMode;
    applyTheme(nextTheme);
    void saveSetting({ type: 'setTheme', theme: nextTheme }, '#theme');
  }
});

window.addEventListener('keydown', (e: KeyboardEvent) => {
  // A held Enter from the form before must not press "Go back" on arrival or confirm a local reset.
  if (e.key === 'Enter' && e.repeat && (ui.view === 'weak' || (ui.view === 'unreadable' && ui.resetArmed))) {
    e.preventDefault();
    return;
  }
  if (e.key === 'Escape') {
    if (ui.view === 'weak') {
      e.preventDefault();
      goBackFromWeak();
      return;
    }
    if (ui.view === 'settings') {
      e.preventDefault();
      ui.view = ui.state?.screen || 'unlocked';
      render();
    } else if (ui.view === '2fa') {
      e.preventDefault();
      goBackFromTwoFactor();
    }
  }
});

async function handleLocalReset(): Promise<void> {
  ui.busy = true;
  render(null);
  const res = await trySend({ type: 'resetLocal' });
  if (res === null) {
    // Background did not answer at all: clear directly and bump stateEpoch so a later wakeup cannot restore data.
    try {
      await clearLocalFallback(ext);
      ui.error = '';
      ui.resetArmed = false;
      ui.resetFailed = false;
      await loadInitialState();
    } catch {
      ui.error = '';
      ui.busy = false;
      ui.resetArmed = false;
      ui.resetFailed = true;
      render('[data-act=retryInit]');
    }
    return;
  }
  ui.busy = false;
  if (res.ok) {
    ui.error = '';
    ui.readFailedCount = 0;
    ui.resetArmed = false;
    ui.resetFailed = false;
    applySnapshot(res.state);
    render();
  } else {
    ui.error = res.error;
    ui.resetArmed = false;
    ui.resetFailed = true;
    render('[data-act=retryInit]');
  }
}

async function loadInitialState(): Promise<void> {
  ui.busy = true;
  if (ui.view === 'unreadable') render(null);
  const res = await send({ type: 'getState' });
  ui.busy = false;
  if (res.ok) {
    ui.error = '';
    ui.readFailedCount = 0;
    ui.resetArmed = false;
    ui.resetFailed = false;
    applySnapshot(res.state);
    render();
    if (res.state.screen === 'syncing') {
      void triggerInitialSync();
    }
  } else {
    ui.error = res.errorCode === 'interrupted' ? '' : res.error;
    ui.readFailedCount++;
    ui.view = 'unreadable';
    render();
  }
}

async function init(): Promise<void> {
  applyTheme(null);
  ext.runtime.onMessage?.addListener((msg, sender) => {
    // Only accept stateChanged from our own extension background, never from a tab.
    if (sender.id !== ext.runtime.id || sender.tab) return;
    if ((msg as { type?: string } | null)?.type !== 'stateChanged' || ui.busy) return;
    void trySend({ type: 'getState' }).then((res) => {
      if (!res?.ok || ui.busy) return;
      const prevScreen = ui.state?.screen;
      if (res.state.screen !== prevScreen) {
        ui.error = '';
        ui.errorField = '';
        ui.saveError = '';
        applySnapshot(res.state);
        render();
      } else if (ui.view === 'unlocked') {
        const scrollTop = app.querySelector<HTMLElement>('.scroll')?.scrollTop ?? 0;
        const active = document.activeElement as HTMLElement | null;
        const act = active?.dataset?.act;
        const itemId = active?.dataset?.itemId;
        applySnapshot(res.state);
        render(null);
        const nextScroll = app.querySelector<HTMLElement>('.scroll');
        if (nextScroll) nextScroll.scrollTop = scrollTop;
        if (act) app.querySelector<HTMLElement>(`[data-act="${act}"]`)?.focus({ preventScroll: true });
        else if (itemId) {
          app.querySelector<HTMLElement>(`[data-item-id="${itemId}"]`)?.focus({ preventScroll: true });
        }
      }
    });
  });
  await loadInitialState();
}

void init();
