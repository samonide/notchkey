/**
 * Independent verification suite for remaining PR 15 Chrome checks (A through E).
 * Made-up data only. Every wait has a bounded timeout.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { FaultProxy } from './fault-proxy.mjs';
import { waitForServer } from './seed.mjs';
import {
  buildCryptoBundle,
  connectViaUi,
  createOneAccount,
  expect,
  fillUntilRefused,
  freeSmallDisk,
  getState,
  killChrome,
  leaveFreeBytes,
  makeExtCopy,
  median,
  percentile,
  postCipher,
  readProbe,
  restartTracked,
  sendMsg,
  sleep,
  startKeepFull,
  stopServiceWorker,
  waitUntil,
  withBrowser,
  withTimeout,
} from './step2a5-rest-common.mjs';

const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const CHECK = arg('--check', '');
const DIST_DIR = arg('--dist', path.join(process.cwd(), 'dist', 'chrome'));
const BASE_DIST_DIR = arg('--base-dist', '');
const TRIALS = Number.parseInt(arg('--trials', '10'), 10);
const FREE_BYTES = Number.parseInt(arg('--free-bytes', '16384'), 10);
const REPORT_PATH = arg('--report', `qa-evidence/rest-${CHECK || 'unknown'}.json`);
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const PROXY_PORT = Number.parseInt(arg('--proxy-port', '19186'), 10);
const ROOT = process.cwd();

function log(msg) {
  process.stdout.write(`[REST-${CHECK}] ${msg}\n`);
}

function writeReport(data) {
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  fs.writeFileSync(REPORT_PATH, JSON.stringify(data, null, 2));
}

function buildTracePrepend(logPort) {
  return `(() => {
    const L = (m) => { fetch('http://127.0.0.1:${logPort}/?m=' + encodeURIComponent(m)).catch(() => {}); };
    const wrapP = (op, info, p) => {
      L('START ' + op + ' ' + info);
      return Promise.resolve(p).then(
        (v) => { L('OK ' + op + ' ' + info); return v; },
        (err) => { L('ERR ' + op + ' ' + info + ' ' + (err?.name || String(err))); throw err; },
      );
    };
    const wrapDir = (dir) => new Proxy(dir, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'getFileHandle') return async (name, opts) => wrapFh(name, await wrapP('getFileHandle', name + (opts?.create ? ':c' : ''), v.call(t, name, opts)));
        if (prop === 'removeEntry') return (name, opts) => wrapP('removeEntry', name, v.call(t, name, opts));
        return v.bind(t);
      },
    });
    const wrapFh = (name, fh) => new Proxy(fh, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'createWritable') return async (opts) => wrapW(name, await wrapP('createWritable', name, v.call(t, opts)));
        if (prop === 'move') return (dest) => wrapP('move', name + '->' + dest, v.call(t, dest));
        return v.bind(t);
      },
    });
    const wrapW = (name, w) => new Proxy(w, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'write') return (...a) => wrapP('w.write', name, v.apply(t, a));
        if (prop === 'close' || prop === 'abort') return (...a) => wrapP('w.' + prop, name, v.apply(t, a));
        return v.bind(t);
      },
    });
    if (navigator.storage?.getDirectory) {
      const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
      navigator.storage.getDirectory = async () => wrapDir(await origGetDir());
    }
    for (const m of ['set', 'remove', 'clear']) {
      const orig = chrome.storage.local[m].bind(chrome.storage.local);
      chrome.storage.local[m] = (...a) => wrapP('local.' + m, m === 'set' && a[0] ? Object.keys(a[0]).join(',') : '', orig(...a));
    }
    L('SW_BOOT');
  })();`;
}

function buildNormalAuditPrepend(logPort) {
  return `(() => {
    const L = (m) => { fetch('http://127.0.0.1:${logPort}/?m=' + encodeURIComponent(m)).catch(() => {}); };
    const origClear = chrome.storage.local.clear.bind(chrome.storage.local);
    chrome.storage.local.clear = (...a) => {
      L('LOCAL_CLEAR');
      return origClear(...a);
    };
    if (navigator.storage?.getDirectory) {
      const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
      navigator.storage.getDirectory = async () => {
        const dir = await origGetDir();
        return new Proxy(dir, {
          get(t, prop) {
            const v = t[prop];
            if (typeof v !== 'function') return v;
            if (prop === 'getFileHandle') {
              return (name, opts) => {
                if (String(name).includes('backup') && opts?.create) L('BACKUP_CREATE:' + name);
                return v.call(t, name, opts);
              };
            }
            return v.bind(t);
          },
        });
      };
    }
  })();`;
}

function buildRepairKillPrepend(logPort, moment) {
  return `(() => {
    const L = (ev) => fetch('http://127.0.0.1:${logPort}/?ev=' + encodeURIComponent(ev)).catch(() => {});
    const moment = ${JSON.stringify(moment)};
    const armed = () => Boolean(globalThis.__qaKillArm);
    let backupReady = false;
    let clearedInHeal = false;
    let restoredInHeal = false;
    let backupRemovedInHeal = false;

    const origClear = chrome.storage.local.clear.bind(chrome.storage.local);
    chrome.storage.local.clear = async (...a) => {
      const r = await origClear(...a);
      if (armed() && backupReady && !clearedInHeal) {
        clearedInHeal = true;
        L('CLEARED_IN_HEAL');
        if (moment === 'after-clear') {
          L('HIT_' + moment);
          await new Promise(() => {});
        }
      }
      return r;
    };

    const origSet = chrome.storage.local.set.bind(chrome.storage.local);
    chrome.storage.local.set = async (items, ...rest) => {
      if (armed() && clearedInHeal && !restoredInHeal) {
        if (moment === 'during-restore') {
          const partial = {};
          if (items && typeof items === 'object') {
            if ('storageGen' in items) partial.storageGen = items.storageGen;
            if ('prefs' in items) partial.prefs = items.prefs;
          }
          await origSet(partial);
          L('HIT_' + moment);
          await new Promise(() => {});
        }
        const r = await origSet(items, ...rest);
        restoredInHeal = true;
        L('RESTORED_IN_HEAL');
        return r;
      }
      return origSet(items, ...rest);
    };

    if (navigator.storage?.getDirectory) {
      const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
      navigator.storage.getDirectory = async () => {
        const dir = await origGetDir();
        return new Proxy(dir, {
          get(t, prop) {
            const v = t[prop];
            if (typeof v !== 'function') return v;
            if (prop === 'removeEntry') {
              return async (name, opts) => {
                if (armed() && name === 'nk-backup.json' && restoredInHeal && !backupRemovedInHeal) {
                  if (moment === 'after-restore') {
                    L('HIT_' + moment);
                    await new Promise(() => {});
                  }
                  const r = await v.call(t, name, opts);
                  backupRemovedInHeal = true;
                  L('BACKUP_REMOVED_IN_HEAL');
                  return r;
                }
                return v.call(t, name, opts);
              };
            }
            if (prop === 'getFileHandle') {
              return async (name, opts) => {
                if (armed() && name === 'nk-clean' && opts?.create && backupRemovedInHeal && moment === 'before-nk-clean-written') {
                  L('HIT_' + moment);
                  await new Promise(() => {});
                }
                const fh = await v.call(t, name, opts);
                if (name !== 'nk-backup.tmp') return fh;
                return new Proxy(fh, {
                  get(ft, fp) {
                    const fv = ft[fp];
                    if (typeof fv !== 'function') return fv;
                    if (fp === 'createWritable') {
                      return async (copts) => {
                        const w = await fv.call(ft, copts);
                        return new Proxy(w, {
                          get(wt, wp) {
                            const wv = wt[wp];
                            if (typeof wv !== 'function') return wv;
                            if (wp === 'write') {
                              return async (data, ...rest) => {
                                if (armed() && moment === 'during-backup-write') {
                                  const partial = typeof data === 'string' ? data.slice(0, Math.max(1, Math.floor(data.length / 2))) : data;
                                  await wv.call(wt, partial);
                                  L('HIT_' + moment);
                                  await new Promise(() => {});
                                }
                                return wv.call(wt, data, ...rest);
                              };
                            }
                            return wv.bind(wt);
                          },
                        });
                      };
                    }
                    if (fp === 'move') {
                      return async (dest) => {
                        const r = await fv.call(ft, dest);
                        if (armed() && dest === 'nk-backup.json') {
                          backupReady = true;
                          L('BACKUP_READY');
                          if (moment === 'after-backup') {
                            L('HIT_' + moment);
                            await new Promise(() => {});
                          }
                        }
                        return r;
                      };
                    }
                    return fv.bind(ft);
                  },
                });
              };
            }
            return v.bind(t);
          },
        });
      };
    }

    chrome.runtime.onMessage.addListener((msg, _sender, send) => {
      if (msg?.type === '__qaArm') {
        globalThis.__qaKillArm = Boolean(msg.arm);
        send({ ok: true });
        return true;
      }
      return false;
    });
  })();`;
}

async function startLogServer(onEvent) {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    onEvent(u.searchParams.get('m') || u.searchParams.get('ev') || '');
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*' });
    res.end('ok');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { srv, port: srv.address().port };
}

/**
 * Full-disk + 16 KB free damage preamble matching the proven repro sequence,
 * ending right after restart R3 with Chrome open on the locked screen (#uf).
 */
async function runFullDisk16kPreamble({ session, popup, proxyUrl, acct, trialTag }) {
  await connectViaUi(popup, proxyUrl, acct);
  await fillUntilRefused(popup, SMALL_DISK);
  await sendMsg(popup, { type: 'setTheme', theme: 'dark' }).catch(() => null);
  freeSmallDisk(SMALL_DISK);
  await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); await r.removeEntry('nk-clean').catch(() => {}); })()`);
  await restartTracked(session, `${trialTag}-r1`);

  leaveFreeBytes(SMALL_DISK, FREE_BYTES);
  const p = await session.openFreshPopup();
  for (const msg of [
    { type: 'getState' },
    { type: 'unlock', masterPassword: acct.password, stayDuration: '4h' },
    { type: 'lock' },
    { type: 'signOut' },
    { type: 'resetLocal' },
  ]) {
    await Promise.race([sendMsg(p, msg, 6000).catch(() => null), sleep(6000)]);
  }
  freeSmallDisk(SMALL_DISK);

  await restartTracked(session, `${trialTag}-r2`);
  let p2 = await session.openFreshPopup();
  await p2.waitForSelector('#sf', 15000);
  await connectViaUi(p2, proxyUrl, acct);
  const beforeDamage = await readProbe(p2);

  await fillUntilRefused(p2, SMALL_DISK);
  const dmgRes = await sendMsg(p2, { type: 'setTheme', theme: 'dark' }).catch((e) => ({
    ok: false,
    error: String(e),
  }));
  freeSmallDisk(SMALL_DISK);
  const afterDamage = await readProbe(p2);

  await restartTracked(session, `${trialTag}-r3`);
  p2 = await session.openFreshPopup();
  await p2.waitForSelector('#uf', 15000);
  const afterR3 = await readProbe(p2);
  return { page: p2, beforeDamage, dmgRes, afterDamage, afterR3 };
}

// ---------------------------------------------------------------------------
// CHECK A: Post-restart changes (stay-unlocked time, fresh sync, new account)
// Each >= 10x at 16 KB free, surviving 2 more restarts.
// ---------------------------------------------------------------------------
async function runCheckA(variant) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK required for Check A');
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle(ROOT, CHECK);
  let trace = [];
  const { srv, port } = await startLogServer((m) => trace.push(m));
  const extDir = makeExtCopy(DIST_DIR, buildTracePrepend(port), `nk-${CHECK}-`);
  const tag = Date.now().toString(36);
  const outcomes = [];

  try {
    for (let i = 1; i <= TRIALS; i++) {
      trace = [];
      const acctA = await createOneAccount(VW_URL, app, {
        email: `qa.a.${variant}.${i}.${tag}@example.test`,
        password: `QaA-${i}-Pw-2026!`,
        items: [{ name: `BaseItem-${i}`, username: `u${i}@example.test`, password: `P-${i}!`, uri: `https://a-${i}.example.test` }],
      });
      const acctB =
        variant === 'signin'
          ? await createOneAccount(VW_URL, app, {
              email: `qa.ab.${i}.${tag}@example.test`,
              password: `QaAB-${i}-Pw-2026!`,
              items: [{ name: `AcctBItem-${i}`, username: `ub${i}@example.test`, password: `PB-${i}!`, uri: `https://ab-${i}.example.test` }],
            })
          : null;

      try {
        const res = await withBrowser({ extDir, baseTmpDir: SMALL_DISK, smallDisk: SMALL_DISK }, async ({ session, popup }) => {
          const pre = await runFullDisk16kPreamble({
            session,
            popup,
            proxyUrl: proxy.url,
            acct: acctA,
            trialTag: `a-${variant}-${i}`,
          });
          const p = pre.page;
          const traceBeforeChange = trace.length;

          if (variant === 'stay') {
            const targetStay = pre.beforeDamage.stayDuration === '7d' ? '12h' : '7d';
            const setRes = await sendMsg(p, { type: 'setStayDuration', stayDuration: targetStay });
            expect(setRes?.ok === true, `setStayDuration failed: ${JSON.stringify(setRes)}`);
            expect(setRes?.state?.stayDuration === targetStay, `stayDuration not updated: ${setRes?.state?.stayDuration}`);

            await restartTracked(session, `a-stay-${i}-r4`);
            const p4 = await session.openFreshPopup();
            const st4 = (await getState(p4))?.state;
            const pr4 = await readProbe(p4);
            expect(st4?.stayDuration === targetStay && pr4.stayDuration === targetStay, `stayDuration lost after R4: state=${st4?.stayDuration} probe=${pr4.stayDuration}`);

            await restartTracked(session, `a-stay-${i}-r5`);
            const p5 = await session.openFreshPopup();
            const st5 = (await getState(p5))?.state;
            const pr5 = await readProbe(p5);
            expect(st5?.stayDuration === targetStay && pr5.stayDuration === targetStay, `stayDuration lost after R5: state=${st5?.stayDuration} probe=${pr5.stayDuration}`);

            const changeTrace = trace.slice(traceBeforeChange);
            return {
              trial: i,
              pass: true,
              targetStay,
              r4Stay: st4.stayDuration,
              r5Stay: st5.stayDuration,
              healed: changeTrace.some((l) => l.includes('START local.clear')),
              dmgQuotaErr: trace.slice(0, traceBeforeChange).some((l) => l.includes('ERR w.write nk-gen')),
            };
          }

          if (variant === 'sync') {
            const newItemName = `PostSyncItem-${i}-${tag}`;
            await postCipher(VW_URL, app, acctA.accessToken, acctA.userKey, {
              name: newItemName,
              username: `new.${i}@example.test`,
              password: `NewPw-${i}!`,
              uri: `https://new-${i}.example.test`,
            });
            const un = await sendMsg(p, { type: 'unlock', masterPassword: acctA.password, stayDuration: '4h' }, 25000);
            expect(un?.ok === true && un?.state?.screen === 'unlocked', `unlock failed: ${JSON.stringify(un)}`);
            const sy = await sendMsg(p, { type: 'sync' }, 25000);
            expect(sy?.ok === true, `sync failed: ${JSON.stringify(sy)}`);
            const synced = await waitUntil(async () => {
              const st = (await getState(p))?.state;
              return JSON.stringify(st?.items || []).includes(newItemName);
            }, 15000, 150);
            expect(synced, `new login ${newItemName} not present after sync`);

            proxy.setConfig({ offline: true });

            await restartTracked(session, `a-sync-${i}-r4`);
            const p4 = await session.openFreshPopup();
            const un4 = await sendMsg(p4, { type: 'unlock', masterPassword: acctA.password, stayDuration: '4h' }, 25000);
            expect(un4?.ok === true && un4?.state?.screen === 'unlocked', `R4 offline unlock failed: ${JSON.stringify(un4)}`);
            expect(JSON.stringify(un4.state.items || []).includes(newItemName), `new login lost after R4`);

            await restartTracked(session, `a-sync-${i}-r5`);
            const p5 = await session.openFreshPopup();
            const un5 = await sendMsg(p5, { type: 'unlock', masterPassword: acctA.password, stayDuration: '4h' }, 25000);
            expect(un5?.ok === true && un5?.state?.screen === 'unlocked', `R5 offline unlock failed: ${JSON.stringify(un5)}`);
            expect(JSON.stringify(un5.state.items || []).includes(newItemName), `new login lost after R5`);

            proxy.setConfig({ offline: false });
            const changeTrace = trace.slice(traceBeforeChange);
            return {
              trial: i,
              pass: true,
              newItemName,
              healed: changeTrace.some((l) => l.includes('START local.clear')),
              dmgQuotaErr: trace.slice(0, traceBeforeChange).some((l) => l.includes('ERR w.write nk-gen')),
            };
          }

          // variant === 'signin'
          await p.waitForSelector('[data-act=switchAccount]', 15000);
          await p.click('[data-act=switchAccount]');
          await p.waitForSelector('#sf', 15000);
          await connectViaUi(p, proxy.url, acctB);
          const stAfterConnect = (await getState(p))?.state;
          expect(stAfterConnect?.email === acctB.email, `expected ${acctB.email}, got ${stAfterConnect?.email}`);
          expect(JSON.stringify(stAfterConnect?.items || []).includes(`AcctBItem-${i}`), 'acctB item missing after connect');

          proxy.setConfig({ offline: true });

          await restartTracked(session, `a-signin-${i}-r4`);
          const p4 = await session.openFreshPopup();
          const st4 = (await getState(p4))?.state;
          expect(st4?.email === acctB.email, `R4 wrong account: ${st4?.email}`);
          const un4 = await sendMsg(p4, { type: 'unlock', masterPassword: acctB.password, stayDuration: '4h' }, 25000);
          expect(un4?.ok === true && JSON.stringify(un4.state.items || []).includes(`AcctBItem-${i}`), 'R4 offline unlock acctB failed');

          await restartTracked(session, `a-signin-${i}-r5`);
          const p5 = await session.openFreshPopup();
          const st5 = (await getState(p5))?.state;
          expect(st5?.email === acctB.email, `R5 wrong account: ${st5?.email}`);
          const un5 = await sendMsg(p5, { type: 'unlock', masterPassword: acctB.password, stayDuration: '4h' }, 25000);
          expect(un5?.ok === true && JSON.stringify(un5.state.items || []).includes(`AcctBItem-${i}`), 'R5 offline unlock acctB failed');

          proxy.setConfig({ offline: false });
          const changeTrace = trace.slice(traceBeforeChange);
          return {
            trial: i,
            pass: true,
            acctBEmail: acctB.email,
            healed: changeTrace.some((l) => l.includes('START local.clear')),
            dmgQuotaErr: trace.slice(0, traceBeforeChange).some((l) => l.includes('ERR w.write nk-gen')),
          };
        });
        outcomes.push(res);
        log(`trial ${i}/${TRIALS}: PASS healed=${res.healed} dmgQuotaErr=${res.dmgQuotaErr}`);
      } catch (err) {
        outcomes.push({ trial: i, pass: false, error: String(err?.message || err) });
        log(`trial ${i}/${TRIALS}: FAIL ${err?.message || err}`);
      } finally {
        proxy.reset();
        freeSmallDisk(SMALL_DISK);
      }
    }
  } finally {
    srv.close();
    await proxy.stop().catch(() => {});
    try {
      fs.rmSync(extDir, { recursive: true, force: true });
    } catch {}
  }

  const pass = outcomes.filter((o) => o.pass).length;
  const fail = outcomes.length - pass;
  const summary = { check: CHECK, variant, freeBytes: FREE_BYTES, total: outcomes.length, pass, fail, outcomes };
  writeReport(summary);
  log(`SUMMARY ${CHECK}: ${pass}/${outcomes.length} passed, ${fail} failed`);
  if (fail > 0) process.exit(1);
}

// ---------------------------------------------------------------------------
// CHECK B: sign out, account switch, Reset on full disk & right after it.
// >= 5 each; old account never comes back over 3 restarts.
// ---------------------------------------------------------------------------
async function runCheckB(timing) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK required for Check B');
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle(ROOT, CHECK);
  const extDir = makeExtCopy(DIST_DIR, '', `nk-${CHECK}-`);
  const tag = Date.now().toString(36);
  const actions = ['signout', 'switch-account', 'reset'];
  const perAction = {};

  try {
    for (const act of actions) {
      const outcomes = [];
      for (let i = 1; i <= TRIALS; i++) {
        const acctA = await createOneAccount(VW_URL, app, {
          email: `qa.b.${timing}.${act}.${i}.${tag}@example.test`,
          password: `QaB-${i}-Pw-2026!`,
          items: [{ name: `OldAcctItem-${i}`, username: `old${i}@example.test`, password: `OldP-${i}!`, uri: `https://old-${i}.example.test` }],
        });
        const acctB =
          act === 'switch-account' && timing === 'after-full'
            ? await createOneAccount(VW_URL, app, {
                email: `qa.bb.${act}.${i}.${tag}@example.test`,
                password: `QaBB-${i}-Pw-2026!`,
                items: [{ name: `NewAcctItem-${i}`, username: `new${i}@example.test`, password: `NewP-${i}!`, uri: `https://new-${i}.example.test` }],
              })
            : null;

        try {
          const res = await withBrowser({ extDir, baseTmpDir: SMALL_DISK, smallDisk: SMALL_DISK }, async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acctA);
            await fillUntilRefused(popup, SMALL_DISK);
            await sendMsg(popup, { type: 'setTheme', theme: 'dark' }).catch(() => null);

            let p = popup;
            if (timing === 'after-full') {
              freeSmallDisk(SMALL_DISK);
              await restartTracked(session, `b-${timing}-${act}-${i}-r0`);
              p = await session.openFreshPopup();
              await p.waitForSelector('#uf', 15000);
            } else {
              startKeepFull(SMALL_DISK);
            }

            let actionResp = null;
            if (act === 'signout') {
              actionResp = await sendMsg(p, { type: 'signOut' }, 15000);
              expect(actionResp && typeof actionResp.ok === 'boolean', `signOut returned non-boolean: ${JSON.stringify(actionResp)}`);
            } else if (act === 'switch-account') {
              if (timing === 'on-full') {
                await sendMsg(p, { type: 'lock' }, 10000);
                p = await session.openFreshPopup();
              }
              await p.waitForSelector('[data-act=switchAccount]', 15000);
              await p.click('[data-act=switchAccount]');
              await p.waitForSelector('#sf', 15000);
              if (acctB) {
                await connectViaUi(p, proxy.url, acctB);
              }
              actionResp = { ok: true };
            } else {
              actionResp = await sendMsg(p, { type: 'resetLocal' }, 15000);
              expect(actionResp && typeof actionResp.ok === 'boolean', `resetLocal returned non-boolean: ${JSON.stringify(actionResp)}`);
            }

            freeSmallDisk(SMALL_DISK);

            const restartChecks = [];
            for (let r = 1; r <= 3; r++) {
              await restartTracked(session, `b-${timing}-${act}-${i}-r${r}`);
              const prPage = await session.openFreshPopup();
              const st = (await getState(prPage))?.state;
              const probe = await readProbe(prPage);
              expect(st?.email !== acctA.email, `R${r}: old account ${acctA.email} returned!`);
              expect(probe.accountEmail !== acctA.email, `R${r}: old account in storage.local!`);
              if (acctB) {
                expect(st?.email === acctB.email, `R${r}: expected switched account ${acctB.email}, got ${st?.email}`);
              } else {
                expect(st?.screen === 'setup', `R${r}: expected setup screen, got ${st?.screen}`);
                expect(!probe.hasAccount && !probe.hasSyncCache, `R${r}: account/syncCache leaked back: ${JSON.stringify(probe)}`);
              }
              restartChecks.push({ restart: r, screen: st?.screen, email: st?.email ?? null, opfs: probe.opfs });
            }

            return { trial: i, pass: true, actionResp, restartChecks };
          });
          outcomes.push(res);
          log(`${timing}/${act} ${i}/${TRIALS}: PASS (3/3 restarts clean)`);
        } catch (err) {
          outcomes.push({ trial: i, pass: false, error: String(err?.message || err) });
          log(`${timing}/${act} ${i}/${TRIALS}: FAIL ${err?.message || err}`);
        } finally {
          proxy.reset();
          freeSmallDisk(SMALL_DISK);
        }
      }
      const pass = outcomes.filter((o) => o.pass).length;
      perAction[act] = { total: outcomes.length, pass, fail: outcomes.length - pass, outcomes };
    }
  } finally {
    await proxy.stop().catch(() => {});
    try {
      fs.rmSync(extDir, { recursive: true, force: true });
    } catch {}
  }

  const totalPass = Object.values(perAction).reduce((s, a) => s + a.pass, 0);
  const totalCount = Object.values(perAction).reduce((s, a) => s + a.total, 0);
  const totalFail = totalCount - totalPass;
  writeReport({ check: CHECK, timing, total: totalCount, pass: totalPass, fail: totalFail, perAction });
  log(`SUMMARY ${CHECK}: ${totalPass}/${totalCount} passed, ${totalFail} failed`);
  if (totalFail > 0) process.exit(1);
}

// ---------------------------------------------------------------------------
// CHECK C: Background SW stopped while disk is still full, then a save.
// Message is true, vault opens, lock works. After freeing space + restart,
// saving works and survives a restart. >= 5 times.
// ---------------------------------------------------------------------------
async function runCheckC() {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK required for Check C');
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle(ROOT, CHECK);
  const extDir = makeExtCopy(DIST_DIR, '', `nk-${CHECK}-`);
  const tag = Date.now().toString(36);
  const outcomes = [];

  try {
    for (let i = 1; i <= TRIALS; i++) {
      const itemName = `SwStopItem-${i}-${tag}`;
      const acct = await createOneAccount(VW_URL, app, {
        email: `qa.c.${i}.${tag}@example.test`,
        password: `QaC-${i}-Pw-2026!`,
        items: [{ name: itemName, username: `uc${i}@example.test`, password: `PC-${i}!`, uri: `https://c-${i}.example.test` }],
      });
      try {
        const res = await withBrowser({ extDir, baseTmpDir: SMALL_DISK, smallDisk: SMALL_DISK }, async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          const beforeFull = await readProbe(popup);
          const targetTheme = beforeFull.theme === 'dark' ? 'light' : 'dark';

          await fillUntilRefused(popup, SMALL_DISK);
          // Keep disk full while stopping the background service worker.
          startKeepFull(SMALL_DISK);
          const swStopped = await stopServiceWorker(session);
          expect(swStopped, 'Failed to stop Chrome service worker while disk was full');

          // Re-open popup and attempt a save while disk is still full.
          const pFull = await session.openFreshPopup();
          const saveOnFull = await sendMsg(pFull, { type: 'setTheme', theme: targetTheme }, 15000);
          expect(saveOnFull && typeof saveOnFull.ok === 'boolean', `saveOnFull invalid reply: ${JSON.stringify(saveOnFull)}`);

          // Truthfulness check: if ok === false, must include an error message and state must reflect reality;
          // if Chrome accepted it in memory (ok === true), state must match what was reported.
          if (saveOnFull.ok === false) {
            expect(typeof saveOnFull.error === 'string' && saveOnFull.error.length > 0, `saveOnFull failed without error message: ${JSON.stringify(saveOnFull)}`);
            expect(saveOnFull.state?.theme !== targetTheme, `saveOnFull reported ok=false but theme changed to ${targetTheme}`);
          } else {
            expect(saveOnFull.state?.theme === targetTheme, `saveOnFull reported ok=true but theme is ${saveOnFull.state?.theme}`);
          }

          // While disk is STILL full: lock works and vault opens (unlock works).
          const lock1 = await sendMsg(pFull, { type: 'lock' }, 15000);
          expect(lock1?.ok === true && lock1?.state?.screen === 'locked', `lock failed on full disk: ${JSON.stringify(lock1)}`);

          const unlockFull = await sendMsg(pFull, { type: 'unlock', masterPassword: acct.password, stayDuration: '4h' }, 25000);
          expect(unlockFull?.ok === true && unlockFull?.state?.screen === 'unlocked', `vault failed to open on full disk: ${JSON.stringify(unlockFull)}`);
          expect(JSON.stringify(unlockFull.state.items || []).includes(itemName), `vault item missing on full disk unlock`);

          const lock2 = await sendMsg(pFull, { type: 'lock' }, 15000);
          expect(lock2?.ok === true && lock2?.state?.screen === 'locked', `second lock failed on full disk: ${JSON.stringify(lock2)}`);

          // Free space and restart Chrome.
          freeSmallDisk(SMALL_DISK);
          await restartTracked(session, `c-${i}-r1`);
          const pR1 = await session.openFreshPopup();
          const saveAfterFree = await sendMsg(pR1, { type: 'setTheme', theme: targetTheme }, 15000);
          expect(saveAfterFree?.ok === true && saveAfterFree?.state?.theme === targetTheme, `save after freeing space failed: ${JSON.stringify(saveAfterFree)}`);

          // Restart Chrome again and verify the saved change survived.
          await restartTracked(session, `c-${i}-r2`);
          const pR2 = await session.openFreshPopup();
          const stR2 = (await getState(pR2))?.state;
          expect(stR2?.theme === targetTheme, `saved theme did not survive restart: ${stR2?.theme}`);

          proxy.setConfig({ offline: true });
          const unR2 = await sendMsg(pR2, { type: 'unlock', masterPassword: acct.password, stayDuration: '4h' }, 25000);
          proxy.setConfig({ offline: false });
          expect(unR2?.ok === true && JSON.stringify(unR2.state.items || []).includes(itemName), `vault item missing after R2`);

          return {
            trial: i,
            pass: true,
            swStopped,
            saveOnFullOk: saveOnFull.ok,
            saveOnFullError: saveOnFull.error || null,
            targetTheme,
            r2Theme: stR2.theme,
          };
        });
        outcomes.push(res);
        log(`trial ${i}/${TRIALS}: PASS saveOnFullOk=${res.saveOnFullOk} err=${JSON.stringify(res.saveOnFullError)} r2Theme=${res.r2Theme}`);
      } catch (err) {
        outcomes.push({ trial: i, pass: false, error: String(err?.message || err) });
        log(`trial ${i}/${TRIALS}: FAIL ${err?.message || err}`);
      } finally {
        proxy.reset();
        freeSmallDisk(SMALL_DISK);
      }
    }
  } finally {
    await proxy.stop().catch(() => {});
    try {
      fs.rmSync(extDir, { recursive: true, force: true });
    } catch {}
  }

  const pass = outcomes.filter((o) => o.pass).length;
  const fail = outcomes.length - pass;
  writeReport({ check: CHECK, total: outcomes.length, pass, fail, outcomes });
  log(`SUMMARY ${CHECK}: ${pass}/${outcomes.length} passed, ${fail} failed`);
  if (fail > 0) process.exit(1);
}

// ---------------------------------------------------------------------------
// CHECK D: Browser killed at 6 moments during repair itself (3 times each).
// Moments: during-backup-write, after-backup, after-clear, during-restore,
// after-restore, before-nk-clean-written. Vault is always there.
// ---------------------------------------------------------------------------
async function runCheckD() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle(ROOT, CHECK);
  let events = [];
  const { srv, port } = await startLogServer((ev) => events.push(ev));
  const tag = Date.now().toString(36);

  const moments = [
    'during-backup-write',
    'after-backup',
    'after-clear',
    'during-restore',
    'after-restore',
    'before-nk-clean-written',
  ];
  const reps = TRIALS; // default 3 via CLI
  const perMoment = {};

  try {
    for (const moment of moments) {
      const outcomes = [];
      const extDir = makeExtCopy(DIST_DIR, buildRepairKillPrepend(port, moment), `nk-d-${moment}-`);
      try {
        for (let r = 1; r <= reps; r++) {
          events = [];
          const itemName = `RepairKillItem-${moment}-${r}-${tag}`;
          const acct = await createOneAccount(VW_URL, app, {
            email: `qa.d.${moment}.${r}.${tag}@example.test`,
            password: `QaD-${r}-Pw-2026!`,
            items: [{ name: itemName, username: `ud${r}@example.test`, password: `PD-${r}!`, uri: `https://d-${r}.example.test` }],
          });
          try {
            const res = await withBrowser({ extDir }, async ({ session, popup }) => {
              await connectViaUi(popup, proxy.url, acct);
              // Remove nk-clean so the next session enters healNow() on the first write.
              await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); await r.removeEntry('nk-clean').catch(() => {}); })()`);
              await restartTracked(session, `d-${moment}-${r}-pre`);

              const p = await session.openFreshPopup();
              await p.waitForSelector('#uf', 15000);
              await sendMsg(p, { type: '__qaArm', arm: true }, 5000);

              // Fire write that triggers healNow(); do not await because it hangs at the target moment.
              p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`).catch(() => {});
              const hitEvent = `HIT_${moment}`;
              const hit = await waitUntil(() => events.includes(hitEvent), 15000, 15);
              expect(hit, `Never reached ${hitEvent}; events=${events.join(',')}`);

              await killChrome(session);

              // Relaunch Chrome with proxy OFFLINE; __qaKillArm resets to false on fresh SW start.
              proxy.setConfig({ offline: true });
              await withTimeout(`relaunch-after-${moment}`, 30000, () => session.launch());
              const p2 = await session.openFreshPopup();
              const st2 = (await getState(p2))?.state;
              expect(st2?.screen === 'locked', `Expected locked after kill at ${moment}, got ${st2?.screen}`);
              expect(st2?.email === acct.email, `Expected ${acct.email}, got ${st2?.email}`);

              const un2 = await sendMsg(p2, { type: 'unlock', masterPassword: acct.password, stayDuration: '4h' }, 25000);
              expect(un2?.ok === true && un2?.state?.screen === 'unlocked', `Offline unlock failed after kill at ${moment}: ${JSON.stringify(un2)}`);
              expect(JSON.stringify(un2.state.items || []).includes(itemName), `Vault item ${itemName} missing after kill at ${moment}`);

              // Verify a subsequent write works and survives one more clean restart.
              const wr = await sendMsg(p2, { type: 'setTheme', theme: 'dark' }, 15000);
              expect(wr?.ok === true && wr?.state?.theme === 'dark', `Post-kill save failed after ${moment}: ${JSON.stringify(wr)}`);

              await restartTracked(session, `d-${moment}-${r}-post`);
              const p3 = await session.openFreshPopup();
              const st3 = (await getState(p3))?.state;
              expect(st3?.theme === 'dark', `Post-kill save lost after restart (${moment}): ${st3?.theme}`);
              const un3 = await sendMsg(p3, { type: 'unlock', masterPassword: acct.password, stayDuration: '4h' }, 25000);
              expect(un3?.ok === true && JSON.stringify(un3.state.items || []).includes(itemName), `Vault item missing after post-kill restart (${moment})`);
              const probe3 = await readProbe(p3);
              proxy.setConfig({ offline: false });

              return {
                rep: r,
                pass: true,
                events: [...events],
                opfsAfter: probe3.opfs,
              };
            });
            outcomes.push(res);
            log(`${moment} ${r}/${reps}: PASS events=[${res.events.join(',')}] opfs=${JSON.stringify(res.opfsAfter)}`);
          } catch (err) {
            outcomes.push({ rep: r, pass: false, events: [...events], error: String(err?.message || err) });
            log(`${moment} ${r}/${reps}: FAIL ${err?.message || err}`);
          } finally {
            proxy.reset();
          }
        }
      } finally {
        try {
          fs.rmSync(extDir, { recursive: true, force: true });
        } catch {}
      }
      const pass = outcomes.filter((o) => o.pass).length;
      perMoment[moment] = { total: outcomes.length, pass, fail: outcomes.length - pass, outcomes };
    }
  } finally {
    srv.close();
    await proxy.stop().catch(() => {});
  }

  const totalPass = Object.values(perMoment).reduce((s, m) => s + m.pass, 0);
  const totalCount = Object.values(perMoment).reduce((s, m) => s + m.total, 0);
  const totalFail = totalCount - totalPass;
  writeReport({ check: CHECK, total: totalCount, pass: totalPass, fail: totalFail, perMoment });
  log(`SUMMARY ${CHECK}: ${totalPass}/${totalCount} passed, ${totalFail} failed`);
  if (totalFail > 0) process.exit(1);
}

// ---------------------------------------------------------------------------
// CHECK E: Normal disk, 20 restarts with small changes.
// No repair runs, and lock/unlock times next to main.
// ---------------------------------------------------------------------------
async function runNormalDiskBench({ label, distDir, proxy, app, tag, restarts }) {
  let auditEvents = [];
  const { srv, port } = await startLogServer((m) => auditEvents.push(m));
  const extDir = makeExtCopy(distDir, buildNormalAuditPrepend(port), `nk-e-${label}-`);
  const acct = await createOneAccount(VW_URL, app, {
    email: `qa.e.${label}.${tag}@example.test`,
    password: `QaE-${label}-Pw-2026!`,
    items: [{ name: `NormItem-${label}`, username: `ue@${label}.example.test`, password: `PE-${label}!`, uri: `https://${label}.example.test` }],
  });

  const lockTimes = [];
  const unlockTimes = [];
  const cycles = [];

  try {
    await withBrowser({ extDir, baseTmpDir: os.tmpdir() }, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, acct);
      const durations = ['4h', '12h', '7d'];
      let p = popup;

      for (let i = 1; i <= restarts; i++) {
        const nextTheme = i % 2 === 1 ? 'dark' : 'light';
        const nextStay = durations[(i - 1) % durations.length];

        const tTheme = await sendMsg(p, { type: 'setTheme', theme: nextTheme }, 15000);
        expect(tTheme?.ok === true, `${label} #${i} setTheme failed: ${JSON.stringify(tTheme)}`);
        const tStay = await sendMsg(p, { type: 'setStayDuration', stayDuration: nextStay }, 15000);
        expect(tStay?.ok === true, `${label} #${i} setStayDuration failed: ${JSON.stringify(tStay)}`);

        const tLock0 = Date.now();
        const lk = await sendMsg(p, { type: 'lock' }, 15000);
        const lockMs = Date.now() - tLock0;
        expect(lk?.ok === true && lk?.state?.screen === 'locked', `${label} #${i} lock failed`);
        lockTimes.push(lockMs);

        const tUnlock0 = Date.now();
        const un = await sendMsg(p, { type: 'unlock', masterPassword: acct.password, stayDuration: nextStay }, 25000);
        const unlockMs = Date.now() - tUnlock0;
        expect(un?.ok === true && un?.state?.screen === 'unlocked', `${label} #${i} unlock failed`);
        unlockTimes.push(unlockMs);

        await restartTracked(session, `e-${label}-r${i}`);
        p = await session.openFreshPopup();
        const st = (await getState(p))?.state;
        const probe = await readProbe(p);
        expect(st?.theme === nextTheme, `${label} #${i} theme lost after restart: got ${st?.theme}, want ${nextTheme}`);
        expect(st?.stayDuration === nextStay, `${label} #${i} stayDuration lost after restart: got ${st?.stayDuration}, want ${nextStay}`);
        expect(!probe.opfs.some((f) => f.includes('backup')), `${label} #${i} unexpected backup file in OPFS: ${JSON.stringify(probe.opfs)}`);

        // Unlock so next cycle can measure lock + unlock cleanly.
        const unPost = await sendMsg(p, { type: 'unlock', masterPassword: acct.password, stayDuration: nextStay }, 25000);
        expect(unPost?.ok === true && unPost?.state?.screen === 'unlocked', `${label} #${i} post-restart unlock failed`);

        cycles.push({ restart: i, nextTheme, nextStay, lockMs, unlockMs, opfs: probe.opfs });
      }
    });
  } finally {
    srv.close();
    try {
      fs.rmSync(extDir, { recursive: true, force: true });
    } catch {}
  }

  const localClearCount = auditEvents.filter((e) => e === 'LOCAL_CLEAR').length;
  const backupCreateCount = auditEvents.filter((e) => e.startsWith('BACKUP_CREATE:')).length;
  return {
    label,
    restartsCompleted: cycles.length,
    repairRuns: localClearCount + backupCreateCount,
    localClearCount,
    backupCreateCount,
    medianLockMs: median(lockTimes),
    p95LockMs: percentile(lockTimes, 95),
    medianUnlockMs: median(unlockTimes),
    p95UnlockMs: percentile(unlockTimes, 95),
    lockTimes,
    unlockTimes,
    cycles,
  };
}

async function runCheckE() {
  expect(Boolean(BASE_DIST_DIR) && fs.existsSync(BASE_DIST_DIR), 'BASE_DIST_DIR required for Check E');
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle(ROOT, CHECK);
  const tag = Date.now().toString(36);

  try {
    const fixRes = await runNormalDiskBench({
      label: 'fix-0d42e7c',
      distDir: DIST_DIR,
      proxy,
      app,
      tag,
      restarts: TRIALS,
    });
    log(
      `fix-0d42e7c: ${fixRes.restartsCompleted}/${TRIALS} restarts, repairRuns=${fixRes.repairRuns}, ` +
        `lockMed=${fixRes.medianLockMs}ms (p95=${fixRes.p95LockMs}ms), unlockMed=${fixRes.medianUnlockMs}ms (p95=${fixRes.p95UnlockMs}ms)`,
    );

    const mainRes = await runNormalDiskBench({
      label: 'main-dbd17b0',
      distDir: BASE_DIST_DIR,
      proxy,
      app,
      tag,
      restarts: TRIALS,
    });
    log(
      `main-dbd17b0: ${mainRes.restartsCompleted}/${TRIALS} restarts, repairRuns=${mainRes.repairRuns}, ` +
        `lockMed=${mainRes.medianLockMs}ms (p95=${mainRes.p95LockMs}ms), unlockMed=${mainRes.medianUnlockMs}ms (p95=${mainRes.p95UnlockMs}ms)`,
    );

    const pass =
      fixRes.restartsCompleted === TRIALS &&
      mainRes.restartsCompleted === TRIALS &&
      fixRes.repairRuns === 0 &&
      mainRes.repairRuns === 0;

    const summary = {
      check: CHECK,
      pass,
      restarts: TRIALS,
      fix: fixRes,
      main: mainRes,
      deltaMs: {
        lockMedian: fixRes.medianLockMs - mainRes.medianLockMs,
        unlockMedian: fixRes.medianUnlockMs - mainRes.medianUnlockMs,
      },
    };
    writeReport(summary);
    log(`SUMMARY ${CHECK}: pass=${pass} deltaLock=${summary.deltaMs.lockMedian}ms deltaUnlock=${summary.deltaMs.unlockMedian}ms`);
    if (!pass) process.exit(1);
  } finally {
    await proxy.stop().catch(() => {});
  }
}

async function main() {
  switch (CHECK) {
    case 'A-stay':
      return runCheckA('stay');
    case 'A-sync':
      return runCheckA('sync');
    case 'A-signin':
      return runCheckA('signin');
    case 'B-on-full':
      return runCheckB('on-full');
    case 'B-after-full':
      return runCheckB('after-full');
    case 'C-sw-stop':
      return runCheckC();
    case 'D-repair-kills':
      return runCheckD();
    case 'E-normal-disk':
      return runCheckE();
    default:
      throw new Error(`Unknown --check value: ${CHECK}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
