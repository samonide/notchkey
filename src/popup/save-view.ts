// Pure HTML builders for the add/edit personal login form, door notes, and sign-out prompts.
import type { GeneratorChoices } from './generator-session.js';
import { esc } from './home-helpers.js';
import { icon, type IconName } from './icons.js';
import {
  canEnterSave,
  hasChanges,
  hasNewPassword,
  isReadOnly,
  isRemovedField,
  type ConflictKey,
  type DoorKey,
  type SaveFormState,
} from './save-session.js';
import { fillIn, SAVE_TXT, sayHtml } from './save-texts.js';

const WHAT_LABEL: Record<'user' | 'pw' | 'notes', string> = {
  user: 'The username',
  pw: 'The password',
  notes: 'The notes',
};

function saveBtn(cls: string, act: string, label: string, extra = ''): string {
  return `<button type="button" class="btn ${cls}" data-act="${act}" ${extra}>${label}</button>`;
}

function saveIb(act: string, ic: IconName, label: string, x = '', extra = '', ok = false): string {
  return `<button type="button" class="ib${ok ? ' ok' : ''}" data-act="${act}"${x !== '' ? ` data-x="${esc(x)}"` : ''} aria-label="${esc(label)}" title="${esc(label)}" ${extra}>${icon(ok ? 'check' : ic)}</button>`;
}

export function renderSaveFormShell(s: SaveFormState): string {
  return `<section class="plate hue" id="eh"></section>
  <form class="scroll" id="ef" autocomplete="off" novalidate>
    <div class="form ed">
      <div>
        <label class="lab" for="e-name">Name</label>
        <div class="box" id="b-name"><input id="e-name" dir="auto" autocomplete="off"></div>
        <div id="h-name"></div>
      </div>
      <div>
        <label class="lab" for="e-user">Username</label>
        <div class="box"><input id="e-user" dir="auto" autocomplete="off" spellcheck="false"></div>
        <div id="h-user"></div>
      </div>
      <div>
        <label class="lab" for="e-pw">Password</label>
        <div class="box"><input id="e-pw" class="mono" type="password" autocomplete="new-password" spellcheck="false" aria-describedby="h-pw"><span id="pwb" style="display:flex"></span></div>
        <div id="gin"></div>
        <div id="h-pw"></div>
      </div>
      <div id="uris" role="group" aria-labelledby="lu"></div>
      <div>
        <label class="lab" for="e-notes">Notes</label>
        <textarea class="ta" id="e-notes" dir="auto"></textarea>
        <div id="h-notes"></div>
      </div>
      ${s.keep ? `<p class="kept">Stays as it is: ${esc(s.keep)}</p>` : ''}
    </div>
  </form>
  <div class="dock" id="dock"></div>`;
}

export function renderSaveUris(s: SaveFormState): string {
  const ro = isReadOnly(s.phase);
  const v = s.v.uris;
  const label = v.length > 1 ? 'Websites' : 'Website';
  const rows = v
    .map(
      (_u, i) =>
        `<div class="box"><input id="e-uri${i}" data-u="${i}" aria-label="Website${v.length > 1 ? ` ${i + 1}` : ''}" autocomplete="off" spellcheck="false"${ro ? ' readonly' : ''}>${v.length > 1 && !ro ? saveIb('saveRmUri', 'x', SAVE_TXT.rmUri.t, String(i)) : ''}</div>`,
    )
    .join('');
  const addBtn = ro
    ? ''
    : `<div class="after" style="margin-top:7px"><button type="button" class="link" data-act="saveAddUri">${SAVE_TXT.addUri.t}</button></div>`;
  return `<span class="lab" id="lu">${label}</span>${rows}<div id="h-uris"></div>${addBtn}`;
}

export function renderInlineGen(s: SaveFormState, g: GeneratorChoices): string {
  if (!s.open || isReadOnly(s.phase)) return '';
  const words = g.kind === 'words';
  const val = words ? g.words : g.length;
  const min = words ? 3 : 8;
  const max = words ? 8 : 64;
  const pct = ((val - min) / (max - min)) * 100;
  const check = (k: 'caps' | 'num' | 'sym', label: string) =>
    `<label class="t"><input type="checkbox" data-sg="${k}" ${g[k] ? 'checked' : ''}>${label}</label>`;
  return `<div class="gin" role="group" aria-label="${SAVE_TXT.gen.t}">
    <div class="r">
      <div class="seg" role="radiogroup" aria-label="Kind">
        <button type="button" role="radio" aria-checked="${!words}" tabindex="${!words ? 0 : -1}" data-act="saveGenKind" data-x="random">Random</button>
        <button type="button" role="radio" aria-checked="${words}" tabindex="${words ? 0 : -1}" data-act="saveGenKind" data-x="words">Words</button>
      </div>
      ${saveBtn('', 'saveGenAgain', `${icon('refresh', 15)}${SAVE_TXT.genAgain.t}`)}
    </div>
    <label class="r">
      <span class="fine">${words ? 'Words' : 'Length'}</span>
      <input type="range" id="s-len" min="${min}" max="${max}" value="${val}" style="--p:${pct}%">
      <output class="num" id="s-lenv">${val}</output>
    </label>
    <div class="r">${check('caps', 'Capitals')}${check('num', 'Numbers')}${words ? '' : check('sym', 'Symbols')}</div>
  </div>`;
}

export function renderOtherRow(s: SaveFormState, k: ConflictKey, serverPwText: string | null): string {
  if (s.updated.includes(k)) {
    return `<p class="after">${SAVE_TXT.updated.t}</p>`;
  }
  const o = s.theirs?.[k];
  if (!o) return '';
  const pw = k === 'pw';
  const mine = Boolean(o.swapped);
  const title = mine ? SAVE_TXT.mine.t : SAVE_TXT.theirs.t;
  if (pw) {
    const body = s.showO && (mine ? o.v : serverPwText !== null)
      ? `<b>${title}</b><span class="mono">${esc(mine ? o.v : serverPwText!)}</span>`
      : mine
        ? SAVE_TXT.mine.t
        : SAVE_TXT.theirsPw.t;
    return `<div class="other"><p>${body}</p>${saveIb('saveShowOtherPw', s.showO ? 'eye-off' : 'eye', s.showO ? 'Hide' : 'Show')}${saveBtn('', 'saveSwap', SAVE_TXT.theirs.a[0], `data-x="${k}"`)}</div>`;
  }
  return `<div class="other"><p><b>${title}</b><span>${esc(o.v) || 'Empty'}</span></p>${saveBtn('', 'saveSwap', SAVE_TXT.theirs.a[0], `data-x="${k}"`)}</div>`;
}

export function renderFieldHint(
  s: SaveFormState,
  k: 'user' | 'pw' | 'notes',
  serverPwText: string | null,
): string {
  const removed = isRemovedField(s, k)
    ? `<p class="after">${fillIn(SAVE_TXT.removed.t, { What: WHAT_LABEL[k] })}</p>`
    : '';
  return renderOtherRow(s, k, serverPwText) + removed;
}

export function renderPwHint(s: SaveFormState, serverPwText: string | null): string {
  const ro = isReadOnly(s.phase);
  const genNote =
    s.gen && hasNewPassword(s) && !s.theirs && !ro && s.why !== 'nsKeys'
      ? `<div class="after"><p>${s.id && s.baseHasPw ? SAVE_TXT.genEdit.t : SAVE_TXT.genNew.t}</p>${s.id && s.baseHasPw && !ro ? `<button type="button" class="link" data-act="saveOldPw">${SAVE_TXT.genEdit.a[0]}</button>` : ''}</div>`
      : '';
  return genNote + renderFieldHint(s, 'pw', serverPwText);
}

export function renderDock(s: SaveFormState, serverHost: string, notesFocused: boolean): string {
  const p = s.phase;
  const dirty = hasChanges(s);
  const box = (k: Parameters<typeof sayHtml>[0], ic: IconName, kind = '') =>
    `<div class="fill-msg ${kind}" role="alert" id="say" tabindex="-1">${icon(ic, 16)}<div>${sayHtml(k, { server: serverHost })}</div></div>`;
  const bar = (left: string, ...buttons: string[]) =>
    `<div class="bar"><span class="state" role="status">${left}</span>${buttons.join('')}</div>`;
  const cancel = saveBtn('bare', 'saveLeave', 'Cancel');
  const go = (act: string, label: string, extra = '') => saveBtn('solid', act, label, extra);

  const keyHint = notesFocused
    ? s.phase === 'edit' && s.lead !== 'back' && !s.asking && hasChanges(s)
      ? 'Ctrl ↵'
      : ''
    : canEnterSave(s)
      ? '↵'
      : '';
  const save = (label = 'Save') =>
    go(
      'saveSubmit',
      `${label}${keyHint && p === 'edit' ? `<span class="key">${keyHint}</span>` : ''}`,
      dirty ? '' : 'aria-disabled="true"',
    );
  const quiet = s.lead
    ? ''
    : s.copied
      ? `<b>${SAVE_TXT.genCopied.t}</b>`
      : dirty
        ? SAVE_TXT.stDirty.t
        : s.id
          ? SAVE_TXT.stIdle.t
          : '';

  if (s.asking) {
    const k = s.gen && hasNewPassword(s) ? 'leaveGen' : 'leave';
    return (
      box(k, 'alert-triangle') +
      bar('', saveBtn('bare danger', 'saveDrop', SAVE_TXT[k].a[1]), go('saveStay', SAVE_TXT[k].a[0]))
    );
  }
  if (p === 'saving' || p === 'checking') {
    const spinner =
      '<svg class="i turn" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M12 3a9 9 0 1 0 9 9"/></svg>';
    const label = p === 'saving' ? SAVE_TXT.saving.t : SAVE_TXT.checking.t;
    return bar(p === 'saving' && s.slow ? SAVE_TXT.saving2.t : '', go('saveNop', `${spinner}${label}`, 'aria-disabled="true"'));
  }
  if (p === 'unsure') {
    const k = s.why === 'unsure2' || s.why === 'unsureWait' ? s.why : 'unsure';
    return box(k, k === 'unsureWait' ? 'refresh' : 'cloud-off') + bar('', saveBtn('bare', 'saveLeave', 'Close'), go('saveCheck', SAVE_TXT.unsure.a[0]));
  }
  if (p === 'failed' && s.why) {
    const k = s.why === 'unsure2' || s.why === 'unsureWait' || s.why === 'unsure' ? 'nsLocal' : s.why;
    const ic: IconName =
      k === 'nsOffline' || k === 'nsServer' || k === 'nsSession'
        ? 'cloud-off'
        : k === 'nsRefused' || k === 'nsPolicy'
          ? 'ban'
          : k === 'unsureNo'
            ? 'refresh'
            : 'alert-triangle';
    const act =
      k === 'nsKeys' ? 'settings' : k === 'deleted' ? 'saveAsNew' : k === 'nsSession' ? 'lock' : 'saveSubmit';
    const msg =
      k === 'nsRefused' && Number.isInteger(s.httpStatus) && (s.httpStatus as number) > 0
        ? `<div class="fill-msg" role="alert" id="say" tabindex="-1">${icon(ic, 16)}<div><p><b>${SAVE_TXT.nsRefused.t.replace(/\.$/, '')} (HTTP ${esc(String(s.httpStatus))}).</b>${SAVE_TXT.nsRefused.b}</p></div></div>`
        : box(k, ic, k === 'unsureNo' ? 'calm' : '');
    return msg + bar('', cancel, go(act, SAVE_TXT[k].a[0]));
  }
  if (p === 'changed') {
    return box('changed', 'refresh') + bar('', cancel, go('saveSubmit', 'Save'));
  }
  return (s.lead ? box(s.lead, 'pencil', 'calm') : '') + bar(quiet, cancel, save());
}

export function renderDoorNote(opts: {
  door: DoorKey;
  org: string;
  addresses: string[];
  serverHost: string;
}): string {
  const { door, org, addresses, serverHost } = opts;
  const ic: IconName =
    door === 'dOffline'
      ? 'cloud-off'
      : door === 'dShared'
        ? 'users'
        : door === 'dUri' || door === 'dKeys' || door === 'dStop'
          ? 'alert-triangle'
          : 'ban';
  const entry = SAVE_TXT[door];
  const actMap: Partial<Record<DoorKey, string>> = {
    dKeys: 'settings',
    dStop: 'back',
    dOffline: 'editItem',
    dSignin: 'lock',
  };
  const act = actMap[door];
  const btn = 'a' in entry && entry.a && act ? saveBtn('', act, entry.a[0]) : '';
  return `<div class="note tall door" role="alert" tabindex="-1" id="door">${icon(ic)}${sayHtml(door, {
    org,
    address: addresses.join(', '),
    server: serverHost,
  })}${btn}</div>`;
}

export function renderSignOutAsk(opts: {
  locked: boolean;
  syncStopped: boolean;
  offline: boolean;
  hasDraft: boolean;
  draftName: string;
  busy: boolean;
}): string {
  const k = opts.locked ? 'outLocked' : 'outT';
  const warn = (key: 'outStop' | 'outOffline' | 'outDraft' | 'outLockedDraft') =>
    `<div class="warnp">${icon(key === 'outOffline' ? 'cloud-off' : 'alert-triangle', 16)}${sayHtml(key, { name: opts.draftName || SAVE_TXT.newT.t }, true)}</div>`;
  const warns: string[] = [];
  if (opts.syncStopped) warns.push(warn('outStop'));
  else if (opts.offline) warns.push(warn('outOffline'));
  if (opts.hasDraft) warns.push(warn(opts.locked ? 'outLockedDraft' : 'outDraft'));
  const off = opts.busy ? 'disabled' : '';
  return `<div class="ask" role="group" aria-labelledby="oh" aria-describedby="od">
    <div id="od"><h2 id="oh">${SAVE_TXT[k].t}</h2><p>${SAVE_TXT[k].b}</p></div>
    ${warns.join('')}
    <div class="btns">
      <button type="button" class="btn solid" data-act="nout" ${off}>${SAVE_TXT[k].a[0]}</button>
      <button type="button" class="btn danger" data-act="out" ${off}>${SAVE_TXT[k].a[1]}</button>
    </div>
  </div>`;
}
