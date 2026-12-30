// Copy for the add/edit personal login and sign-out screens. Keep values escaped with fillInEsc().
import { esc } from './home-helpers.js';

export interface SaveTextEntry {
  t: string;
  b?: string;
  a?: readonly string[];
}

export const SAVE_TXT = {
  // Ways in
  none: { t: 'No login for this site yet.', a: ['Add a login'] },
  plus: { t: 'Add a login' },
  pencil: { t: 'Edit' },
  fresh: { t: 'Getting the latest version…' },
  // Form
  newT: { t: 'New login' },
  editT: { t: 'Edit {name}' },
  addUri: { t: 'Add another address' },
  rmUri: { t: 'Remove this address' },
  gen: { t: 'Generate a password' },
  genAgain: { t: 'Another' },
  needName: { t: 'Give it a name first.' },
  removed: { t: '{What} will be removed when you save.' },
  stIdle: { t: 'Nothing changed yet' },
  stDirty: { t: 'Not saved yet' },
  // Generated password, not saved yet
  genNew: { t: 'Not saved yet. Save it before you use it on the site.' },
  genEdit: {
    t: 'Not saved yet. Save it before you use it on the site. The old one goes into the login’s password history.',
    a: ['Put the old one back'],
  },
  genCopied: { t: 'Copied, but not saved yet' },
  // Saving and its results
  saving: { t: 'Saving…' },
  saving2: { t: 'Still saving. You can close notchkey.' },
  saved: { t: 'Saved on your server' },
  nsOffline: {
    t: 'Not saved. Can’t reach {server}.',
    b: 'What you typed is still here. Check your connection, or your VPN, then try again.',
    a: ['Try again'],
  },
  nsRefused: {
    t: 'Not saved. The server refused it.',
    b: 'What you typed is still here. Try again, or ask whoever runs the server.',
    a: ['Try again'],
  },
  nsPolicy: {
    t: 'Not saved. Your organisation doesn’t allow personal logins.',
    b: 'What you typed is still here. Ask whoever runs your server.',
    a: ['Try again'],
  },
  nsSession: {
    t: 'Not saved. Your session ended.',
    b: 'What you typed is still here. Nothing was sent. Sign in again to save.',
    a: ['Sign in again'],
  },
  nsServer: {
    t: 'Not saved. {server} had a problem.',
    b: 'What you typed is still here. Nothing was sent. Try again in a moment.',
    a: ['Try again'],
  },
  nsStop: {
    t: 'Not saved. Sync stopped for your safety.',
    b: 'What you typed is still here. Nothing was sent. Check the note on the home screen first.',
    a: ['Try again'],
  },
  nsCheck: {
    t: 'Not saved. notchkey couldn’t check your account.',
    b: 'What you typed is still here. Nothing was sent. Sync, then try again.',
    a: ['Try again'],
  },
  nsSelfCheck: {
    t: 'Not saved. notchkey stopped before sending.',
    b: 'What you typed is still here. The login didn’t pass its check on this device, so nothing was sent.',
    a: ['Try again'],
  },
  nsNoName: {
    t: 'Not saved. Give it a name first.',
    b: 'What you typed is still here. Enter a name, then save again.',
    a: ['Save'],
  },
  nsLocal: {
    t: 'Not saved. Something went wrong on this device.',
    b: 'What you typed is still here. Nothing was sent. Try again.',
    a: ['Try again'],
  },
  nsLong: {
    t: 'Not saved. The notes are too long.',
    b: 'What you typed is still here. Shorten the notes, then save again.',
    a: ['Save'],
  },
  nsDisk: {
    t: 'Not saved. notchkey couldn’t get ready to save.',
    b: 'What you typed is still here. Restarting the browser may help, but clears it, so copy a new password first.',
    a: ['Try again'],
  },
  nsKeys: {
    t: 'Not saved. Your vault key changed on the server.',
    b: 'If you changed it, copy what you need from here, then sign out and connect again. If not, ask whoever runs the server.',
    a: ['Settings'],
  },
  changed: {
    t: 'Not saved. This login was changed elsewhere.',
    b: 'Both versions are shown where they differ. Save keeps what is in the boxes.',
    a: ['Save'],
  },
  theirs: { t: 'On your server now', b: '{value}', a: ['Use this'] },
  mine: { t: 'What you typed', b: '{value}', a: ['Use this'] },
  theirsPw: { t: 'On your server now: a different password', a: ['Show', 'Use this'] },
  updated: { t: 'Updated from your server.' },
  deleted: {
    t: 'Not saved. This login was deleted elsewhere.',
    b: 'What you typed is still here. You can save it as a new login.',
    a: ['Save as new'],
  },
  unsure: {
    t: 'We don’t know if the server saved it.',
    b: 'The connection dropped before it answered. Check before you try again.',
    a: ['Check now'],
  },
  checking: { t: 'Checking…' },
  unsure2: {
    t: 'Still no answer from {server}.',
    b: 'What you typed is still here. Check again when you’re back online.',
    a: ['Check now'],
  },
  unsureWait: {
    t: 'It isn’t on your server yet.',
    b: 'It may still arrive. notchkey checks again by itself within 30 seconds.',
    a: ['Check now'],
  },
  unsureNo: {
    t: 'It wasn’t saved.',
    b: 'What you typed is still here, so you can save it now.',
    a: ['Save'],
  },
  onlyServer: {
    t: 'Saved on your server',
    b: 'It works here now, but this computer couldn’t store it. Free up some disk space, then sync before you close the browser.',
    a: ['Sync'],
  },
  // Leaving and coming back
  back: { t: 'You’re back where you left off.', b: 'This isn’t saved yet.' },
  waits: { t: '“{name}” isn’t saved yet', b: 'It’s kept until you close the browser.', a: ['Continue'] },
  waitsUnsure: {
    t: 'We don’t know if “{name}” was saved',
    b: 'Check before you add it again.',
    a: ['Check'],
  },
  draftLost: {
    t: 'A login you hadn’t saved is lost',
    b: 'Your vault key changed, so notchkey can’t open it any more. If you’d already set its new password on the site, reset it there.',
    a: ['OK'],
  },
  oneFirst: { t: 'Finish this one first.', b: 'Save it, or cancel it, then start the next.' },
  leave: { t: 'Leave without saving?', b: 'What you changed here will be lost.', a: ['Keep editing', 'Leave'] },
  leaveGen: {
    t: 'Leave without saving?',
    b: 'The new password is lost too. If it’s already set on the site, save it first.',
    a: ['Keep editing', 'Leave'],
  },
  // Can't be edited
  dShared: {
    t: 'Shared logins can’t be edited here yet',
    b: 'This one is from {org}. Change it in your server’s web vault.',
  },
  dOld: {
    t: 'This login is in an older format',
    b: 'notchkey can show it, but not change it. Change it in your server’s web vault.',
  },
  dUri: {
    t: 'An address may have been changed',
    b: '{address} didn’t pass a check, so this login can’t be edited here. Look at it in your server’s web vault. If the address is right, remove it there and add it again.',
  },
  dParts: {
    t: 'notchkey doesn’t know every part of this login',
    b: 'Saving could lose something. Change it in your server’s web vault.',
  },
  dKeys: {
    t: 'Your vault key changed on the server',
    b: 'Logins can’t be changed until you connect again. If you changed the key, sign out and connect again. If not, ask whoever runs the server.',
    a: ['Settings'],
  },
  dStop: {
    t: 'Sync stopped for your safety',
    b: 'Logins can’t be changed until that’s solved. The note on the home screen says what to do.',
    a: ['Show the note'],
  },
  dOffline: {
    t: 'Can’t reach {server}',
    b: 'Logins can be changed only while your server answers. Check your connection, or your VPN.',
    a: ['Try again'],
  },
  dSignin: {
    t: 'Sign in again to make changes',
    b: 'Your server ended this session. Your logins still work here.',
    a: ['Sign in again'],
  },
  dAsk: { t: 'This login asks for it before you can edit.', a: ['Continue', 'Cancel'] },
  dAskBack: {
    t: 'This login asks for it again before you can go on with your unsaved changes.',
    a: ['Continue', 'Cancel'],
  },
  addOffline: { t: 'Can’t add now. No connection' },
  addStop: { t: 'Can’t add now. See the note' },
  // Signing out
  outT: {
    t: 'Sign out on this computer?',
    b: 'Your vault is removed from here and stays on your server. To come back you need the server address, your email and your master password.',
    a: ['Stay signed in', 'Sign out'],
  },
  outLocked: {
    t: 'Sign out of this account first?',
    b: 'notchkey keeps one account at a time. This vault is removed from this computer and stays on your server.',
    a: ['Stay signed in', 'Sign out'],
  },
  outStop: {
    t: 'Sync stopped for your safety.',
    b: 'After signing out, notchkey can’t compare the server’s keys any more. If you didn’t change them, check the server first.',
  },
  outOffline: {
    t: 'Your server can’t be reached.',
    b: 'You can’t connect again until it answers.',
  },
  outDraft: { t: '“{name}” isn’t saved yet.', b: 'Signing out clears it.' },
  outLockedDraft: { t: 'An unsaved login is lost too.' },
} as const satisfies Record<string, SaveTextEntry>;

export type SaveTextKey = keyof typeof SAVE_TXT;

export function fillIn(template: string, vars: Record<string, string> = {}): string {
  return template.replace(/\{(\w+)\}/g, (match, key) => (key in vars ? vars[key]! : match));
}

export function sayHtml(key: SaveTextKey, vars: Record<string, string> = {}, spaceBetween = false): string {
  const entry: SaveTextEntry = SAVE_TXT[key];
  const escaped: Record<string, string> = {};
  for (const [k, v] of Object.entries(vars)) escaped[k] = esc(v);
  const title = fillIn(entry.t, escaped);
  const body = entry.b ? fillIn(entry.b, escaped) : '';
  return `<p><b>${title}</b>${spaceBetween && body ? ' ' : ''}${body}</p>`;
}
