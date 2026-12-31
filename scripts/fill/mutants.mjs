// Takes one safety check out at a time. The named test has to notice, or it proves nothing.
// `browser`: the check only matters there (Firefox shows extensions the real form.action).
// `unit`: name pattern in tests/fill.test.ts. `page`: case id in cases.mjs. `popup` tests need no entry here.
import * as esbuild from 'esbuild';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(import.meta.dirname, '../..');
const PAGE = 'src/fill/page.ts';
const BG = 'src/background/fill.ts';

export const MUTANTS = [
  {
    name: 'no document mark',
    file: PAGE,
    swap: [
      ["if (!state) return { stop: 'changed' };", 'if (!state) return again();'],
      [
        "  if (args.mode === 'kept') {",
        "  function again() { world.__notchkeyFill = { doc: '', ...(findLogin() as LoginForm) }; return fill(world.__notchkeyFill); }\n  if (args.mode === 'kept') {",
      ],
      ['  // One mark, one fill\n  const mark = state.mark;', '  return fill(state);\n  function fill(state: State): any {\n  if (args.mode !== "fill") return { stop: "changed" };\n  const mark = args.mark;'],
      ["    ),\n  );\n  return { ok: true };\n}", "    ),\n  );\n  return { ok: true };\n  }\n}"],
    ],
    page: 'A reload, held at fill',
  },
  { name: 'no address check', file: PAGE, swap: [['location.href !== args.url || ', '']], page: 'A pushState to another path, held at fill' },
  { name: 'no time limit', file: PAGE, swap: [[' || Date.now() > args.deadline', '']], page: 'A page stuck longer than the write may wait' },
  { name: 'no second check before the password', file: PAGE, swap: [["if (!isUnchanged()) return { stop: written.length ? 'half' : 'changed' };", '']], page: 'A username handler: action changed' },
  { name: 'no check for a page that is leaving', file: PAGE, swap: [['if (leaving || ', 'if (']], page: 'A username handler: reload' },
  { name: 'same fields not compared', file: PAGE, swap: [['now.form === form &&', ''], ['now.user === user &&', ''], ['now.pass === pass &&', '']], page: 'A form swapped for a copy, held at fill' },
  { name: 'destination not compared', file: PAGE, swap: [['destinationsOf(now.form).every((d) => args.destinations.includes(d))', 'true']], page: 'A action changed, held at fill' },
  { name: 'opacity not checked', file: PAGE, swap: [['return opacity >= 0.5;', 'return true;']], page: 'B opacity 0.01 on a parent' },
  { name: 'size not checked', file: PAGE, swap: [['if (box.width < 20 || box.height < 10) return false;\n    const options', 'const options']], page: 'B 16x8 on the fields' },
  { name: 'cover not checked', file: PAGE, swap: [['isShown(el) && isOnTop(el);', 'isShown(el);']], page: 'B covered by a box' },
  { name: 'sign-up not recognised', file: PAGE, swap: [["if (own.length > 1 || tokens(pass).includes('new-password') || hiddenNew) signup = true;\n      else if", 'if']], page: 'E change password, three' },
  { name: 'hidden new-password field ignored', file: PAGE, swap: [[' || hiddenNew', '']], page: 'E unmarked visible password, hidden new-password' },
  { name: 'first of several forms', file: PAGE, swap: [['if (found.length > 1) {', 'if (found.length > 9) {']], page: 'F header login and page login' },
  { name: 'formaction ignored', file: PAGE, swap: [["attr(b, 'formaction') ?? action", 'action']], page: 'D formaction on the button' },
  { name: 'form.action used', file: PAGE, swap: [["const action = attr(form, 'action');", 'const action = String(form.action);']], page: 'D input named action', browser: 'chrome' },
  { name: 'blocked pages not recognised', file: PAGE, swap: [["if (isBlocked()) return { stop: 'blocked' };\n\n  if (args.mode === 'open')", "if (args.mode === 'open')"]], page: 'O sandboxed page' },

  { name: 'tab not checked again', file: BG, swap: [["if (!tab?.active || cleanUrl(tab.url) !== cleanUrl(page.url)) return stop('changed');", '']], unit: 'tab switch at step "tab"' },
  { name: 'another tab accepted', file: BG, swap: [["if (!tab || tab.id !== s.tabId || !tab.url) return stop('changed');", "if (!tab?.url) return stop('changed');"]], unit: 'never moves on to another tab' },
  { name: 'closed popup ignored', file: BG, swap: [["if (!s.open) return stop('changed');", '']], unit: 'closing the popup stops it' },
  { name: 'lock and sync ignored', file: BG, swap: [["if (vault !== 'ok') return vault === 'locked' ? stop('locked') : 'stale';", '']], unit: 'lock, lock and unlock' },
  { name: 'login not matched again', file: BG, swap: [["const match = found.matches.find((m) => m.id === itemId);", 'const match = found.matches[0];']], unit: 'matches the login again itself' },
  { name: 'other site not refused', file: BG, swap: [["if (!target || !same) return { kind: 'stop', stop: 'refused', to };", 'if (!target) continue;']], unit: 'judges where the form sends' },
  { name: 'https to http allowed', file: BG, swap: [["return insecure ? { kind: 'stop', stop: 'tohttp', to: insecure } : warn;", 'return warn;']], unit: 'judges where the form sends' },
  { name: 'fast second press counts', file: BG, swap: [['deps.now() - s.armed.at < MIN_READ_MS', 'false']], unit: 'counts a second press only' },
  { name: 'held Enter counts', file: BG, swap: [["if (req.repeat) return { kind: 'ignored' };", '']], unit: 'counts a second press only' },
  { name: 'any second press accepts', file: BG, swap: [['if (keys.some((k) => !before.includes(k))) {', 'if (keys.length && !s.armed) {']], unit: 'counts a second press only' },
  { name: 'no second look after the master password', file: BG, swap: [['      ready = await check();\n', '']], unit: 'looks again after checking it' },
  { name: 'closed organisation opened', file: 'src/crypto/org-keys.ts', swap: [["if (entry.status !== 2 || entry.enabled !== true) {", 'if (false) {']], unit: 'shared login of a closed organisation' },
  { name: 'Fill opens Copy too', file: 'src/background/controller.ts', swap: [['verifyMasterPassword(itemId, masterPassword, false)', 'verifyMasterPassword(itemId, masterPassword, true)']], unit: 'is good for one fill and never opens Copy' },
];

/** Fails when the text of a check moved, so a mutant can't silently change nothing. */
export const mutate = (mutant) => ({
  name: 'mutant',
  setup(build) {
    build.onLoad({ filter: /\.ts$/ }, (args) => {
      if (args.path !== path.join(ROOT, mutant.file)) return;
      let contents = fs.readFileSync(args.path, 'utf8');
      for (const [find, replace] of mutant.swap) {
        if (contents.split(find).length !== 2) throw new Error(`"${mutant.name}": not found once: ${find}`);
        contents = contents.replace(find, () => replace);
      }
      return { contents, loader: 'ts' };
    });
  },
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const list = [null, ...MUTANTS.filter((m) => m.unit)];
  const missed = [];
  const one = async () => {
    for (let i; (i = list.length); ) {
      const mutant = list.shift();
      const outfile = path.join(ROOT, 'out/fill-mutants', String(i), 'fill.test.mjs');
      await esbuild.build({
        entryPoints: [path.join(ROOT, 'tests/fill.test.ts')],
        outfile, bundle: true, format: 'esm', platform: 'node', packages: 'external', logLevel: 'error',
        plugins: mutant ? [mutate(mutant)] : [],
      });
      const args = ['--test', '--test-reporter=tap', ...(mutant ? [`--test-name-pattern=${mutant.unit}`] : []), outfile];
      let out = '';
      const proc = spawn(process.execPath, args, { cwd: ROOT });
      proc.stdout.on('data', (d) => (out += d));
      await new Promise((r) => proc.on('close', r));
      const count = (what) => Number(out.match(new RegExp(`^# ${what} (\\d+)`, 'm'))?.[1] ?? 0);
      const good = mutant ? count('fail') > 0 && /ERR_ASSERTION/.test(out) : count('fail') === 0 && count('pass') > 20;
      console.log(`${good ? 'ok  ' : 'MISS'} ${mutant ? `without check, test fails: ${mutant.name}` : `unchanged code passes (${count('pass')})`}`);
      if (!good) missed.push(mutant?.name ?? 'unchanged');
    }
  };
  await Promise.all([one(), one(), one()]);
  process.exit(missed.length ? 1 : 0);
}
