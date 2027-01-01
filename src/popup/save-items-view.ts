/**
 * Pure DOM-builder UI for Secure Note (type 2), Card (type 3), and Identity (type 4)
 * create/edit screens plus click-only Card/Identity fill cards.
 *
 * Security invariants:
 * - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` usage: `createElement` + `textContent` only.
 * - Zero inline `style=` attributes: all styles reuse anchor tokens from `home.css`.
 * - Sensitive fields (CVV, SSN, passport, license) are masked by default (`type="password"`).
 * - Non-blocking Luhn warning never echoes the card number.
 * - In `edit` mode, blank optional fields are omitted (`undefined`) so existing encrypted
 *   values are preserved verbatim by the background controller.
 * - `resetSaveItemViewState` wipes all plaintext values, reveal flags, and errors on
 *   close, lock, sign-out, or submit.
 */

import type { SaveItemDraft, SaveItemKind } from '../background/save-items.js';
import type { CardDraft, IdentityDraft, SecureNoteDraft } from '../crypto/save-items.js';
import type { VaultItemSummary } from '../types/vault.js';
import { esc } from './home-helpers.js';

export type SaveItemMode = 'create' | 'edit';

export interface SaveItemViewState {
  mode: SaveItemMode;
  kind: SaveItemKind;
  itemId: string;
  locked: boolean;
  busy: boolean;
  error: string;
  notice: string;
  noticeKind: 'info' | 'good' | 'bad';
  luhnWarning: boolean;
  revealed: Record<string, boolean>;

  // Common
  name: string;
  notes: string;
  folderId: string;
  favorite: boolean;

  // Card
  cardholderName: string;
  brand: string;
  number: string;
  expMonth: string;
  expYear: string;
  code: string;

  // Identity
  title: string;
  firstName: string;
  middleName: string;
  lastName: string;
  email: string;
  phone: string;
  company: string;
  username: string;
  address1: string;
  address2: string;
  address3: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  ssn: string;
  passportNumber: string;
  licenseNumber: string;
}

export interface ItemFillFeedback {
  itemId: string;
  busy: boolean;
  ok: boolean | null;
  message: string;
}

export function createSaveItemViewState(
  kind: SaveItemKind = 'note',
  mode: SaveItemMode = 'create',
  itemId = '',
): SaveItemViewState {
  return {
    mode,
    kind,
    itemId,
    locked: false,
    busy: false,
    error: '',
    notice: '',
    noticeKind: 'info',
    luhnWarning: false,
    revealed: {},

    name: '',
    notes: '',
    folderId: '',
    favorite: false,

    cardholderName: '',
    brand: '',
    number: '',
    expMonth: '',
    expYear: '',
    code: '',

    title: '',
    firstName: '',
    middleName: '',
    lastName: '',
    email: '',
    phone: '',
    company: '',
    username: '',
    address1: '',
    address2: '',
    address3: '',
    city: '',
    state: '',
    postalCode: '',
    country: '',
    ssn: '',
    passportNumber: '',
    licenseNumber: '',
  };
}

/** Wipe all plaintext secrets, drafts, reveal flags, and notices on close/lock/sign-out/submit. */
export function resetSaveItemViewState(state: SaveItemViewState): void {
  state.itemId = '';
  state.locked = false;
  state.busy = false;
  state.error = '';
  state.notice = '';
  state.noticeKind = 'info';
  state.luhnWarning = false;
  state.revealed = {};

  state.name = '';
  state.notes = '';
  state.folderId = '';
  state.favorite = false;

  state.cardholderName = '';
  state.brand = '';
  state.number = '';
  state.expMonth = '';
  state.expYear = '';
  state.code = '';

  state.title = '';
  state.firstName = '';
  state.middleName = '';
  state.lastName = '';
  state.email = '';
  state.phone = '';
  state.company = '';
  state.username = '';
  state.address1 = '';
  state.address2 = '';
  state.address3 = '';
  state.city = '';
  state.state = '';
  state.postalCode = '';
  state.country = '';
  state.ssn = '';
  state.passportNumber = '';
  state.licenseNumber = '';
}

export function isSaveItemKind(val: string | undefined): val is SaveItemKind {
  return val === 'note' || val === 'card' || val === 'identity';
}

export function itemTypeToSaveKind(type: number): SaveItemKind | null {
  if (type === 2) return 'note';
  if (type === 3) return 'card';
  if (type === 4) return 'identity';
  return null;
}

/** Standard non-throwing Luhn check over digits only (empty returns true). */
export function passesLuhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D+/g, '');
  if (digits.length === 0) return true;
  if (digits.length < 12) return true;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/**
 * Build the exact wire draft expected by `vaultCreateItem` / `vaultEditItem`.
 * In `edit` mode, empty strings remain `undefined` so existing encrypted fields stay intact.
 */
export function buildSaveItemDraft(state: SaveItemViewState): SaveItemDraft {
  const isEdit = state.mode === 'edit';
  const opt = (val: string): string | null | undefined => {
    const trimmed = val.trim();
    if (trimmed.length > 0) return trimmed;
    return isEdit ? undefined : null;
  };
  const common = {
    name: state.name.trim(),
    notes: opt(state.notes),
    folderId: isEdit ? (state.folderId.trim() ? state.folderId.trim() : undefined) : (state.folderId.trim() || null),
    favorite: state.favorite,
  };

  if (state.kind === 'note') {
    const draft: SecureNoteDraft = {
      ...common,
      secureNoteType: 0,
    };
    return draft;
  }

  if (state.kind === 'card') {
    const numDigits = state.number.replace(/[\s-]+/g, '').trim();
    const draft: CardDraft = {
      ...common,
      cardholderName: opt(state.cardholderName),
      brand: opt(state.brand),
      number: numDigits.length > 0 ? numDigits : isEdit ? undefined : null,
      expMonth: opt(state.expMonth),
      expYear: opt(state.expYear),
      code: opt(state.code),
    };
    return draft;
  }

  const draft: IdentityDraft = {
    ...common,
    title: opt(state.title),
    firstName: opt(state.firstName),
    middleName: opt(state.middleName),
    lastName: opt(state.lastName),
    email: opt(state.email),
    phone: opt(state.phone),
    company: opt(state.company),
    username: opt(state.username),
    address1: opt(state.address1),
    address2: opt(state.address2),
    address3: opt(state.address3),
    city: opt(state.city),
    state: opt(state.state),
    postalCode: opt(state.postalCode),
    country: opt(state.country),
    ssn: opt(state.ssn),
    passportNumber: opt(state.passportNumber),
    licenseNumber: opt(state.licenseNumber),
  };
  return draft;
}

/** Compact Settings entry card for creating Secure Notes, Cards, and Identities. */
export function renderSaveItemsSettingsEntry(): string {
  const rows: Array<{ kind: SaveItemKind; label: string; desc: string }> = [
    { kind: 'note', label: 'New secure note', desc: 'Encrypted free-form note' },
    { kind: 'card', label: 'New card', desc: 'Payment card with click-only fill' },
    { kind: 'identity', label: 'New identity', desc: 'Contact & address profile' },
  ];
  const html = rows
    .map(
      (r) =>
        `<button type="button" class="tools-menu-row" data-act="openSaveItem" data-x="${r.kind}"><span class="tools-menu-tx">${r.label}<small>${r.desc}</small></span><span class="tools-menu-go" aria-hidden="true">New</span></button>`,
    )
    .join('');
  return `<div class="v3-card" aria-label="Create item"><h3>New items</h3><div class="tools-menu-list">${html}</div></div>`;
}

/**
 * Click-only Fill card rendered on Card (type 3) and Identity (type 4) detail pages.
 * Never echoes any card number, CVV, SSN, or identity value.
 */
export function renderItemFillCardHtml(
  item: VaultItemSummary,
  feedback: ItemFillFeedback | null,
): string {
  if (item.type !== 3 && item.type !== 4) return '';
  const isCard = item.type === 3;
  const label = isCard ? 'Fill card' : 'Fill identity';
  const note = isCard
    ? 'Click only. CVV is skipped by default for safety.'
    : 'Click only. Government IDs (SSN, passport, license) are skipped by default for safety.';
  const disabled = Boolean(item.shared || item.error || item.sharedState === 'closed' || (feedback?.itemId === item.id && feedback.busy));
  const statusHtml =
    feedback && feedback.itemId === item.id && feedback.message
      ? `<p class="tools-msg${feedback.ok === false ? ' bad' : feedback.ok === true ? ' good' : ''}" role="${feedback.ok === false ? 'alert' : 'status'}">${esc(feedback.message)}</p>`
      : '';
  return `<div class="v3-card si-detail-card" aria-label="${esc(label)}">
    <p>${esc(note)}</p>
    <button type="button" class="btn solid tools-btn-wide" data-act="fillSaveItem" id="si-detail-fill"${disabled ? ' disabled' : ''}>${feedback?.itemId === item.id && feedback.busy ? 'Filling…' : esc(label)}</button>
    ${statusHtml}
  </div>`;
}

export interface SaveItemActions {
  onBack(): void;
  onSubmit(): void;
  onToggleReveal(fieldKey: string): void;
}

export interface SaveItemRenderContext {
  doc: Document;
  state: SaveItemViewState;
  actions: SaveItemActions;
}

type ElTag = keyof HTMLElementTagNameMap;

function el<K extends ElTag>(
  doc: Document,
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function btn(
  doc: Document,
  label: string,
  className: string,
  onClick: () => void,
  disabled = false,
): HTMLButtonElement {
  const b = el(doc, 'button', className, label);
  b.type = 'button';
  b.disabled = disabled;
  b.addEventListener('click', onClick);
  return b;
}

function renderStatusBox(doc: Document, state: SaveItemViewState): HTMLElement | null {
  if (state.error) {
    const box = el(doc, 'div', 'tools-msg bad', state.error);
    box.setAttribute('role', 'alert');
    return box;
  }
  if (state.notice) {
    const cls =
      state.noticeKind === 'bad'
        ? 'tools-msg bad'
        : state.noticeKind === 'good'
          ? 'tools-msg good'
          : 'tools-msg';
    const box = el(doc, 'div', cls, state.notice);
    box.setAttribute('role', state.noticeKind === 'bad' ? 'alert' : 'status');
    return box;
  }
  return null;
}

function kindTitle(state: SaveItemViewState): string {
  const verb = state.mode === 'edit' ? 'Edit' : 'New';
  if (state.kind === 'note') return `${verb} secure note`;
  if (state.kind === 'card') return `${verb} card`;
  return `${verb} identity`;
}

function addTextField(
  doc: Document,
  parent: HTMLElement,
  opts: {
    id: string;
    label: string;
    type?: string;
    placeholder?: string;
    value: string;
    maxLength?: number;
    onInput: (val: string) => void;
  },
): HTMLInputElement {
  const fld = el(doc, 'div', 'tools-fld');
  const lbl = el(doc, 'label', undefined, opts.label);
  lbl.setAttribute('for', opts.id);
  const inp = el(doc, 'input', 'tools-inp');
  inp.id = opts.id;
  inp.type = opts.type ?? 'text';
  inp.autocomplete = 'off';
  if (opts.placeholder) inp.placeholder = opts.placeholder;
  if (opts.maxLength) inp.maxLength = opts.maxLength;
  inp.value = opts.value;
  inp.addEventListener('input', () => opts.onInput(inp.value));
  fld.appendChild(lbl);
  fld.appendChild(inp);
  parent.appendChild(fld);
  return inp;
}

function addMaskedField(
  doc: Document,
  parent: HTMLElement,
  state: SaveItemViewState,
  actions: SaveItemActions,
  opts: {
    id: string;
    key: string;
    label: string;
    placeholder?: string;
    maxLength?: number;
    value: string;
    onInput: (val: string) => void;
  },
): HTMLInputElement {
  const revealed = Boolean(state.revealed[opts.key]);
  const fld = el(doc, 'div', 'tools-fld');
  const lbl = el(doc, 'label', undefined, opts.label);
  lbl.setAttribute('for', opts.id);
  const row = el(doc, 'div', 'vo-cf-val');
  const inp = el(doc, 'input', 'tools-inp');
  inp.id = opts.id;
  inp.type = revealed ? 'text' : 'password';
  inp.autocomplete = 'off';
  if (opts.placeholder) inp.placeholder = opts.placeholder;
  if (opts.maxLength) inp.maxLength = opts.maxLength;
  inp.value = opts.value;
  inp.addEventListener('input', () => opts.onInput(inp.value));
  const revBtn = btn(
    doc,
    revealed ? 'Hide' : 'Reveal',
    'btn quiet tools-btn-inline',
    () => actions.onToggleReveal(opts.key),
    state.busy,
  );
  revBtn.id = `${opts.id}-reveal`;
  row.appendChild(inp);
  row.appendChild(revBtn);
  fld.appendChild(lbl);
  fld.appendChild(row);
  parent.appendChild(fld);
  return inp;
}

/** Build the complete Note/Card/Identity create/edit DOM tree without `innerHTML` or inline styles. */
export function buildSaveItemView(ctx: SaveItemRenderContext): HTMLElement {
  const { doc, state, actions } = ctx;
  const root = el(doc, 'div', 'v tools-root');

  const plate = el(doc, 'section', 'plate hue own tools-plate');
  const dh = el(doc, 'div', 'dh');
  const backBtn = btn(doc, 'Back', 'btn bare tools-btn-inline', () => actions.onBack());
  backBtn.setAttribute('data-act', 'saveItemBack');
  backBtn.setAttribute('aria-label', 'Back');
  dh.appendChild(backBtn);
  dh.appendChild(el(doc, 'h1', 'tools-title', kindTitle(state)));
  dh.appendChild(el(doc, 'span', 'tools-badge', state.kind === 'note' ? 'Note' : state.kind === 'card' ? 'Card' : 'Identity'));
  plate.appendChild(dh);
  root.appendChild(plate);

  const scroll = el(doc, 'div', 'tools-scroll');
  const pad = el(doc, 'div', 'v3-pad');

  if (state.locked) {
    const locked = el(doc, 'div', 'v3-card bad');
    locked.setAttribute('role', 'alert');
    locked.appendChild(el(doc, 'h3', undefined, 'Vault is locked'));
    locked.appendChild(el(doc, 'p', undefined, 'Unlock your vault to create or edit items.'));
    pad.appendChild(locked);
    scroll.appendChild(pad);
    root.appendChild(scroll);
    return root;
  }

  const status = renderStatusBox(doc, state);
  if (status) pad.appendChild(status);

  if (state.mode === 'edit') {
    pad.appendChild(
      el(
        doc,
        'p',
        'tools-fine',
        'Leave masked or blank optional fields empty to keep their currently saved encrypted values.',
      ),
    );
  }

  const saveBtn = btn(
    doc,
    state.busy ? 'Saving…' : state.mode === 'edit' ? 'Save changes' : 'Save item',
    'btn solid',
    () => actions.onSubmit(),
    state.busy || state.name.trim().length === 0,
  );
  saveBtn.id = 'si-save';

  const card = el(doc, 'div', 'v3-card');
  addTextField(doc, card, {
    id: 'si-name',
    label: 'Name',
    placeholder: state.kind === 'note' ? 'e.g. Recovery notes' : state.kind === 'card' ? 'e.g. Personal Visa' : 'e.g. Home address',
    value: state.name,
    onInput: (val) => {
      state.name = val;
      saveBtn.disabled = state.busy || val.trim().length === 0;
    },
  });

  if (state.kind === 'card') {
    addTextField(doc, card, {
      id: 'si-card-holder',
      label: 'Cardholder name',
      placeholder: 'Name on card',
      value: state.cardholderName,
      onInput: (val) => {
        state.cardholderName = val;
      },
    });
    addTextField(doc, card, {
      id: 'si-card-brand',
      label: 'Brand',
      placeholder: 'Visa, Mastercard, Amex…',
      value: state.brand,
      onInput: (val) => {
        state.brand = val;
      },
    });

    const luhnBox = el(
      doc,
      'p',
      state.luhnWarning ? 'tools-msg warn' : 'tools-msg tools-hidden',
      'Card number did not pass the Luhn check. Double-check the digits before saving.',
    );
    luhnBox.id = 'si-luhn-warn';
    luhnBox.setAttribute('role', 'status');

    addTextField(doc, card, {
      id: 'si-card-number',
      label: 'Card number',
      placeholder: '4000 0000 0000 4242',
      value: state.number,
      onInput: (val) => {
        state.number = val;
        const bad = val.replace(/\D+/g, '').length >= 12 && !passesLuhnCheck(val);
        state.luhnWarning = bad;
        luhnBox.className = bad ? 'tools-msg warn' : 'tools-msg tools-hidden';
      },
    });
    card.appendChild(luhnBox);

    const expRow = el(doc, 'div', 'si-grid-2');
    addTextField(doc, expRow, {
      id: 'si-card-month',
      label: 'Exp month',
      placeholder: '01–12',
      maxLength: 2,
      value: state.expMonth,
      onInput: (val) => {
        state.expMonth = val;
      },
    });
    addTextField(doc, expRow, {
      id: 'si-card-year',
      label: 'Exp year',
      placeholder: '2030',
      maxLength: 4,
      value: state.expYear,
      onInput: (val) => {
        state.expYear = val;
      },
    });
    card.appendChild(expRow);

    addMaskedField(doc, card, state, actions, {
      id: 'si-card-code',
      key: 'code',
      label: 'Security code (CVV)',
      placeholder: '•••',
      maxLength: 4,
      value: state.code,
      onInput: (val) => {
        state.code = val;
      },
    });
  } else if (state.kind === 'identity') {
    const nameRow = el(doc, 'div', 'si-grid-2');
    addTextField(doc, nameRow, {
      id: 'si-id-title',
      label: 'Title',
      placeholder: 'Dr., Ms., Mr.',
      value: state.title,
      onInput: (val) => {
        state.title = val;
      },
    });
    addTextField(doc, nameRow, {
      id: 'si-id-first',
      label: 'First name',
      value: state.firstName,
      onInput: (val) => {
        state.firstName = val;
      },
    });
    card.appendChild(nameRow);

    const nameRow2 = el(doc, 'div', 'si-grid-2');
    addTextField(doc, nameRow2, {
      id: 'si-id-middle',
      label: 'Middle name',
      value: state.middleName,
      onInput: (val) => {
        state.middleName = val;
      },
    });
    addTextField(doc, nameRow2, {
      id: 'si-id-last',
      label: 'Last name',
      value: state.lastName,
      onInput: (val) => {
        state.lastName = val;
      },
    });
    card.appendChild(nameRow2);

    addTextField(doc, card, {
      id: 'si-id-email',
      label: 'Email',
      type: 'email',
      placeholder: 'ada@example.test',
      value: state.email,
      onInput: (val) => {
        state.email = val;
      },
    });
    addTextField(doc, card, {
      id: 'si-id-phone',
      label: 'Phone',
      type: 'tel',
      placeholder: '+1 555 0100',
      value: state.phone,
      onInput: (val) => {
        state.phone = val;
      },
    });
    const orgRow = el(doc, 'div', 'si-grid-2');
    addTextField(doc, orgRow, {
      id: 'si-id-company',
      label: 'Company',
      value: state.company,
      onInput: (val) => {
        state.company = val;
      },
    });
    addTextField(doc, orgRow, {
      id: 'si-id-username',
      label: 'Username',
      value: state.username,
      onInput: (val) => {
        state.username = val;
      },
    });
    card.appendChild(orgRow);

    addTextField(doc, card, {
      id: 'si-id-addr1',
      label: 'Address line 1',
      value: state.address1,
      onInput: (val) => {
        state.address1 = val;
      },
    });
    addTextField(doc, card, {
      id: 'si-id-addr2',
      label: 'Address line 2',
      value: state.address2,
      onInput: (val) => {
        state.address2 = val;
      },
    });
    addTextField(doc, card, {
      id: 'si-id-addr3',
      label: 'Address line 3',
      value: state.address3,
      onInput: (val) => {
        state.address3 = val;
      },
    });

    const locRow = el(doc, 'div', 'si-grid-2');
    addTextField(doc, locRow, {
      id: 'si-id-city',
      label: 'City',
      value: state.city,
      onInput: (val) => {
        state.city = val;
      },
    });
    addTextField(doc, locRow, {
      id: 'si-id-state',
      label: 'State / Province',
      value: state.state,
      onInput: (val) => {
        state.state = val;
      },
    });
    card.appendChild(locRow);

    const locRow2 = el(doc, 'div', 'si-grid-2');
    addTextField(doc, locRow2, {
      id: 'si-id-postal',
      label: 'Postal code',
      value: state.postalCode,
      onInput: (val) => {
        state.postalCode = val;
      },
    });
    addTextField(doc, locRow2, {
      id: 'si-id-country',
      label: 'Country',
      value: state.country,
      onInput: (val) => {
        state.country = val;
      },
    });
    card.appendChild(locRow2);

    addMaskedField(doc, card, state, actions, {
      id: 'si-id-ssn',
      key: 'ssn',
      label: 'Social Security Number',
      value: state.ssn,
      onInput: (val) => {
        state.ssn = val;
      },
    });
    addMaskedField(doc, card, state, actions, {
      id: 'si-id-passport',
      key: 'passportNumber',
      label: 'Passport number',
      value: state.passportNumber,
      onInput: (val) => {
        state.passportNumber = val;
      },
    });
    addMaskedField(doc, card, state, actions, {
      id: 'si-id-license',
      key: 'licenseNumber',
      label: 'License number',
      value: state.licenseNumber,
      onInput: (val) => {
        state.licenseNumber = val;
      },
    });
  }

  const notesFld = el(doc, 'div', 'tools-fld');
  const notesLbl = el(doc, 'label', undefined, 'Notes');
  notesLbl.setAttribute('for', 'si-notes');
  const notesInp = el(doc, 'textarea', 'tools-textarea');
  notesInp.id = 'si-notes';
  notesInp.value = state.notes;
  notesInp.addEventListener('input', () => {
    state.notes = notesInp.value;
  });
  notesFld.appendChild(notesLbl);
  notesFld.appendChild(notesInp);
  card.appendChild(notesFld);

  const favRow = el(doc, 'div', 'tools-opt');
  const favLbl = el(doc, 'label', undefined, 'Favourite');
  favLbl.setAttribute('for', 'si-fav');
  const favSw = el(doc, 'input', 'sw');
  favSw.id = 'si-fav';
  favSw.type = 'checkbox';
  favSw.checked = state.favorite;
  favSw.addEventListener('change', () => {
    state.favorite = favSw.checked;
  });
  favRow.appendChild(favLbl);
  favRow.appendChild(favSw);
  card.appendChild(favRow);

  const actRow = el(doc, 'div', 'tools-row-actions');
  actRow.appendChild(saveBtn);
  actRow.appendChild(btn(doc, 'Cancel', 'btn quiet', () => actions.onBack(), state.busy));
  card.appendChild(actRow);

  pad.appendChild(card);
  scroll.appendChild(pad);
  root.appendChild(scroll);

  return root;
}
