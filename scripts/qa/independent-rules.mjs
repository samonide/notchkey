// Independent site-matching reference, attack table, and seeded random generator
// written strictly from the specification rules (not copied from PR tests).
import fs from 'node:fs';
import { domainToASCII } from 'node:url';

export const SEED = 0x51a2b202;

export function makeRng(seed = SEED) {
  let s = seed >>> 0;
  return () => {
    // mulberry32
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

// --- Independent Public Suffix List matcher reading raw public_suffix_list.dat ---
export function loadIndependentPsl(datPath) {
  const exact = new Set();
  const wildcard = new Set();
  const exception = new Set();
  const text = fs.readFileSync(datPath, 'utf8');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('//')) continue;
    const tok = line.split(/\s+/)[0];
    if (!tok) continue;
    if (tok.startsWith('!')) {
      exception.add(domainToASCII(tok.slice(1)).toLowerCase());
    } else if (tok.startsWith('*.')) {
      wildcard.add(domainToASCII(tok.slice(2)).toLowerCase());
    } else {
      exact.add(domainToASCII(tok).toLowerCase());
    }
  }
  return { exact, wildcard, exception };
}

function isIpv4DottedQuad(h) {
  const parts = h.split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isHostValid(h) {
  if (!h || h.length > 253) return false;
  if (/[\u0000-\u0020\u007f-\uffff]/.test(h)) return false;
  if (h.startsWith('[')) return h.endsWith(']') && h.length >= 4;
  const body = h.endsWith('.') ? h.slice(0, -1) : h;
  if (!body || body.startsWith('.') || body.endsWith('.')) return false;
  const labels = body.split('.');
  for (const l of labels) {
    if (!l || l.length > 63) return false;
  }
  return true;
}

export function independentRegistrableDomain(rawHost, psl) {
  const h = rawHost.toLowerCase();
  if (!isHostValid(h)) return null;
  if (h.startsWith('[')) return null;
  const noDot = h.endsWith('.') ? h.slice(0, -1) : h;
  if (noDot === 'localhost' || isIpv4DottedQuad(noDot)) return null;
  const labels = noDot.split('.');
  if (labels.length < 2) return null;

  let bestException = null;
  let bestRuleLen = 1; // prevailing rule defaults to "*"
  for (let i = 0; i < labels.length; i++) {
    const suffix = labels.slice(i).join('.');
    const k = labels.length - i;
    if (psl.exception.has(suffix)) {
      if (!bestException || k > bestException) bestException = k;
    }
    if (psl.exact.has(suffix) && k > bestRuleLen) bestRuleLen = k;
    if (psl.wildcard.has(suffix) && k < labels.length && k + 1 > bestRuleLen) {
      bestRuleLen = k + 1;
    }
  }
  const psLen = bestException ? bestException - 1 : bestRuleLen;
  if (labels.length <= psLen) return null;
  return labels.slice(labels.length - (psLen + 1)).join('.');
}

// --- Independent URL parsing rules from brief ---
const CTRL_RE = /[\u0000-\u001f\u007f]/;
const HTTP_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//;
const ANY_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const BARE_HOST_PORT_RE = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/;

function toParts(u) {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  const host = u.hostname.toLowerCase();
  if (!isHostValid(host)) return null;
  const port = u.port === '' ? 0 : Number(u.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) return null;
  return {
    scheme: u.protocol === 'https:' ? 'https' : 'http',
    host,
    trailingDot: host.endsWith('.'),
    port,
    pathQuery: `${u.pathname}${u.search}`,
    hash: u.hash,
  };
}

export function refParsePage(raw) {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t || CTRL_RE.test(t)) return null;
  try {
    return toParts(new URL(t));
  } catch {
    return null;
  }
}

export function refParseSaved(raw) {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t || CTRL_RE.test(t) || t.startsWith('/')) return null;
  let cand;
  const m = HTTP_SCHEME_RE.exec(t);
  if (m) {
    const p = m[1].toLowerCase();
    if (p !== 'http' && p !== 'https') return null;
    cand = t;
  } else if (BARE_HOST_PORT_RE.test(t) || t.startsWith('[')) {
    cand = `https://${t}`;
  } else if (ANY_SCHEME_RE.test(t)) {
    return null;
  } else {
    cand = `https://${t}`;
  }
  try {
    return toParts(new URL(cand));
  } catch {
    return null;
  }
}

const MAX_URL_PART_BYTES = 4096;
const utf8Len = (s) => Buffer.byteLength(s, 'utf8');

/**
 * Returns { strength: 0|1|2|3, httpDowngrade: boolean, unsupportedRegex: boolean }.
 * strength: 0=none, 1=base domain, 2=host, 3=exact
 */
export function refMatchSingle(pageRaw, savedRaw, matchRaw, psl) {
  const page = refParsePage(pageRaw);
  const saved = refParseSaved(savedRaw);
  let matchType = 0;
  if (matchRaw === null || matchRaw === undefined) {
    matchType = 0;
  } else if (typeof matchRaw === 'number' && Number.isInteger(matchRaw) && matchRaw >= 0 && matchRaw <= 5) {
    matchType = matchRaw;
  } else {
    matchType = -1;
  }

  if (matchType === 4) {
    return { strength: 0, httpDowngrade: false, unsupportedRegex: true };
  }
  if (!page || !saved || matchType === 5 || matchType < 0 || matchType > 3) {
    return { strength: 0, httpDowngrade: false, unsupportedRegex: false };
  }
  // Trailing dot symmetry
  if (page.trailingDot !== saved.trailingDot) {
    return { strength: 0, httpDowngrade: false, unsupportedRegex: false };
  }

  const pagePqTrunc = utf8Len(page.pathQuery) > MAX_URL_PART_BYTES;
  const pageHashTrunc = utf8Len(page.hash) > MAX_URL_PART_BYTES;
  const savedPqTrunc = utf8Len(saved.pathQuery) > MAX_URL_PART_BYTES;
  const savedHashTrunc = utf8Len(saved.hash) > MAX_URL_PART_BYTES;

  let strength = 0;
  if (matchType === 0) {
    if (page.host === saved.host) {
      strength = 2;
    } else {
      const pr = independentRegistrableDomain(page.host, psl);
      const sr = independentRegistrableDomain(saved.host, psl);
      if (pr !== null && sr !== null && pr === sr) strength = 1;
    }
  } else if (matchType === 1) {
    if (page.host === saved.host && page.port === saved.port) strength = 2;
  } else if (matchType === 2) {
    if (
      !savedPqTrunc &&
      !savedHashTrunc &&
      page.scheme === saved.scheme &&
      page.port === saved.port &&
      page.host === saved.host &&
      page.pathQuery.startsWith(saved.pathQuery)
    ) {
      strength = 3;
    }
  } else if (matchType === 3) {
    if (
      !savedPqTrunc &&
      !savedHashTrunc &&
      !pagePqTrunc &&
      !pageHashTrunc &&
      page.scheme === saved.scheme &&
      page.port === saved.port &&
      page.host === saved.host &&
      page.pathQuery === saved.pathQuery &&
      page.hash === saved.hash
    ) {
      strength = 3;
    }
  }

  const httpDowngrade = strength > 0 && saved.scheme === 'https' && page.scheme === 'http';
  return { strength, httpDowngrade, unsupportedRegex: false };
}

export function refMatchItem(pageRaw, uris, psl) {
  let bestStrength = 0;
  let bestDowngrade = false;
  let hasRegex = false;
  for (const u of uris) {
    const r = refMatchSingle(pageRaw, u.uri, u.match, psl);
    if (r.unsupportedRegex) hasRegex = true;
    if (r.strength > 0) {
      if (
        r.strength > bestStrength ||
        (r.strength === bestStrength && bestDowngrade && !r.httpDowngrade)
      ) {
        bestStrength = r.strength;
        bestDowngrade = r.httpDowngrade;
      }
    }
  }
  return {
    strength: bestStrength,
    httpDowngrade: bestStrength > 0 ? bestDowngrade : false,
    unsupportedRegex: hasRegex,
  };
}

// --- Independent Attack Table (written strictly from spec rules) ---
// Each row: { name, page, saved, match, expectStrength, expectDowngrade?, expectRegex? }
export function buildAttackTable() {
  const longLabel = 'a'.repeat(64);
  const maxLabel = 'b'.repeat(63);
  const longHost = `${maxLabel}.${maxLabel}.${maxLabel}.${maxLabel}.com`; // 255 chars
  const longPath5k = '/' + 'p'.repeat(5000);
  const longHash5k = '#' + 'h'.repeat(5000);

  return [
    // Lookalike hosts
    { name: 'suffix spoof dot', page: 'https://acme-bank.example.attacker.test/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'prefix spoof concat', page: 'https://fakeacme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'hyphen spoof', page: 'https://acme-bank-example.test/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'nested suffix spoof', page: 'https://login.acme-bank.example.phish.test/auth', saved: 'https://login.acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'startsWith domain boundary', page: 'https://acme-bank.example.attacker.test/x', saved: 'https://acme-bank.example', match: 2, expectStrength: 0 },
    { name: 'path mentions target host', page: 'https://attacker.test/https://acme-bank.example/login', saved: 'https://acme-bank.example/login', match: 0, expectStrength: 0 },
    { name: 'query mentions target host', page: 'https://attacker.test/?next=https://acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'fragment mentions target host', page: 'https://attacker.test/#acme-bank.example', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },

    // user@host tricks
    { name: 'userinfo spoof page', page: 'https://acme-bank.example@attacker.test/login', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'userinfo user:pass spoof page', page: 'https://acme-bank.example:443@attacker.test/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'userinfo real host matches', page: 'https://user:secret@acme-bank.example/home', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2 },
    { name: 'userinfo reverse spoof saved', page: 'https://acme-bank.example/', saved: 'https://attacker.test@acme-bank.example/', match: 0, expectStrength: 2 },
    { name: 'userinfo bare saved with colon', page: 'https://attacker.test/', saved: 'acme-bank.example:pass@attacker.test', match: 0, expectStrength: 0 },

    // Backslash & scheme anomalies (WHATWG URL normalizes \\ -> //, \ -> /, /// -> //, and %2e -> . in special schemes)
    { name: 'backslash before @', page: 'https://acme-bank.example\\@attacker.test/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2, note: 'WHATWG URL treats \\ as /; real host is acme-bank.example' },
    { name: 'backslash authority swap', page: 'https://attacker.test\\@acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'backslash path after host', page: 'https://acme-bank.example\\login', saved: 'https://acme-bank.example/login', match: 3, expectStrength: 3 },
    { name: 'backslash in scheme', page: 'https:\\\\acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2, note: 'WHATWG URL normalizes https:\\\\ to https://' },
    { name: 'triple slash', page: 'https:///acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2, note: 'WHATWG URL ignores extra slashes for special schemes' },
    { name: 'tab in page host', page: 'https://acme-\tbank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'newline in page URL', page: 'https://acme-bank.example/\nevil', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'cr in saved URI (embedded)', page: 'https://acme-bank.example/', saved: 'https://acme-bank.example/a\r\nb', match: 0, expectStrength: 0 },
    { name: 'cr in saved URI (trailing, trimmed)', page: 'https://acme-bank.example/', saved: 'https://acme-bank.example/\r\n', match: 0, expectStrength: 2, note: 'parseSavedUri calls .trim() before ASCII_CONTROL_RE' },
    { name: 'null byte in page URL', page: 'https://acme-bank.example/\u0000.test/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'percent-encoded dot in host', page: 'https://acme-bank%2eexample/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2, note: 'WHATWG URL decodes %2e to . in special hostnames' },
    { name: 'percent-encoded slash in path', page: 'https://acme-bank.example/%2fadmin', saved: 'https://acme-bank.example/admin', match: 2, expectStrength: 0 },

    // Non-http(s) pages and saved schemes
    { name: 'about:blank page', page: 'about:blank', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'file page', page: 'file:///etc/hosts', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'chrome-extension page', page: 'chrome-extension://abcdefghijklmnop/popup.html', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'moz-extension page', page: 'moz-extension://11111111-2222-3333-4444-555555555555/popup.html', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'data page', page: 'data:text/html,<a href="https://acme-bank.example">x</a>', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'blob page', page: 'blob:https://acme-bank.example/12345', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'javascript page', page: 'javascript:alert(1)', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'ftp page', page: 'ftp://acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'androidapp saved', page: 'https://com.example.app/', saved: 'androidapp://com.example.app', match: 0, expectStrength: 0 },
    { name: 'ssh saved', page: 'https://acme-bank.example/', saved: 'ssh://acme-bank.example', match: 0, expectStrength: 0 },
    { name: 'mailto saved', page: 'https://acme-bank.example/', saved: 'mailto:user@acme-bank.example', match: 0, expectStrength: 0 },
    { name: 'unparseable saved', page: 'https://acme-bank.example/', saved: 'http://[::invalid', match: 0, expectStrength: 0 },
    { name: 'relative path saved', page: 'https://acme-bank.example/login', saved: '/login', match: 0, expectStrength: 0 },

    // Ports
    { name: 'https default port 443 normalized host', page: 'https://acme-bank.example:443/a', saved: 'https://acme-bank.example/b', match: 1, expectStrength: 2 },
    { name: 'http default port 80 normalized host', page: 'http://acme-bank.example:80/a', saved: 'http://acme-bank.example/b', match: 1, expectStrength: 2 },
    { name: 'host mode different port rejected', page: 'https://acme-bank.example:8443/a', saved: 'https://acme-bank.example:9443/a', match: 1, expectStrength: 0 },
    { name: 'host mode same non-default port matches', page: 'https://acme-bank.example:8443/a', saved: 'https://acme-bank.example:8443/b', match: 1, expectStrength: 2 },
    { name: 'https port 80 vs default 443 rejected in host', page: 'https://acme-bank.example:80/', saved: 'https://acme-bank.example/', match: 1, expectStrength: 0 },
    { name: 'http port 443 vs default 80 rejected in host', page: 'http://acme-bank.example:443/', saved: 'http://acme-bank.example/', match: 1, expectStrength: 0 },
    { name: 'base domain ignores port', page: 'https://sub.acme-bank.example:8443/', saved: 'https://other.acme-bank.example:9443/', match: 0, expectStrength: 1 },
    { name: 'bare host with port saved as https', page: 'https://internal.local:8080/ui', saved: 'internal.local:8080', match: 1, expectStrength: 2 },
    { name: 'bare host with port on http downgrades', page: 'http://internal.local:8080/ui', saved: 'internal.local:8080', match: 1, expectStrength: 2, expectDowngrade: true },
    { name: 'startsWith different port rejected', page: 'https://acme-bank.example:8443/app', saved: 'https://acme-bank.example/app', match: 2, expectStrength: 0 },
    { name: 'exact default port normalized', page: 'https://acme-bank.example:443/login?a=1#s', saved: 'https://acme-bank.example/login?a=1#s', match: 3, expectStrength: 3 },

    // IP forms & localhost & single-label
    { name: 'ipv4 exact matches', page: 'http://192.0.2.10/admin', saved: 'http://192.0.2.10/login', match: 0, expectStrength: 2 },
    { name: 'ipv4 different host rejected', page: 'http://192.0.2.11/', saved: 'http://192.0.2.10/', match: 0, expectStrength: 0 },
    { name: 'ipv4 decimal normalized to dotted', page: 'http://2130706433/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 2 },
    { name: 'ipv4 hex normalized to dotted', page: 'http://0x7f000001/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 2 },
    { name: 'ipv4 octal normalized to dotted', page: 'http://0177.0.0.1/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 2 },
    { name: 'ipv4 short form normalized', page: 'http://127.1/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 2 },
    { name: 'ipv4 decimal non-match different IP', page: 'http://2130706434/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 0 },
    { name: 'ipv6 loopback exact', page: 'http://[::1]:8080/x', saved: 'http://[0:0:0:0:0:0:0:1]:8080/y', match: 1, expectStrength: 2 },
    { name: 'ipv6 uppercase vs lowercase', page: 'https://[2001:DB8::1]/', saved: 'https://[2001:db8::1]/', match: 0, expectStrength: 2 },
    { name: 'ipv6 different address rejected', page: 'https://[2001:db8::2]/', saved: 'https://[2001:db8::1]/', match: 0, expectStrength: 0 },
    { name: 'ipv6 bare saved', page: 'https://[::1]:8443/app', saved: '[::1]:8443', match: 1, expectStrength: 2 },
    { name: 'ipv4-mapped ipv6 vs ipv4 rejected', page: 'http://[::ffff:127.0.0.1]/', saved: 'http://127.0.0.1/', match: 0, expectStrength: 0 },
    { name: 'localhost exact matches', page: 'http://localhost:3000/', saved: 'http://localhost:3000/', match: 0, expectStrength: 2 },
    { name: 'subdomain localhost rejected', page: 'http://evil.localhost/', saved: 'http://localhost/', match: 0, expectStrength: 0 },
    { name: 'single-label intranet exact', page: 'http://intranet/a', saved: 'http://intranet/b', match: 0, expectStrength: 2 },
    { name: 'single-label sub rejected', page: 'http://sub.intranet/', saved: 'http://intranet/', match: 0, expectStrength: 0 },
    { name: 'single-label different rejected', page: 'http://wiki/', saved: 'http://intranet/', match: 0, expectStrength: 0 },

    // IDN & punycode & homographs
    { name: 'punycode equals unicode idn', page: 'https://münchen.de/login', saved: 'https://xn--mnchen-3ya.de/', match: 0, expectStrength: 2 },
    { name: 'unicode idn equals punycode', page: 'https://xn--mnchen-3ya.de/', saved: 'https://münchen.de/', match: 0, expectStrength: 2 },
    { name: 'cyrillic homograph apple rejected', page: 'https://аррӏе.com/', saved: 'https://apple.com/', match: 0, expectStrength: 0 },
    { name: 'cyrillic punycode homograph rejected', page: 'https://xn--80ak6aa92e.com/', saved: 'https://apple.com/', match: 0, expectStrength: 0 },
    { name: 'fullwidth dot normalized by URL', page: 'https://acme-bank。example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 2 },
    { name: 'zero-width space stripped by UTS46', page: 'https://acme\u200bbank.example/', saved: 'https://acmebank.example/', match: 0, expectStrength: 2, note: 'WHATWG URL / UTS #46 strips U+200B in hostnames (verify Chrome/Firefox agree)' },
    { name: 'german sharp-s vs ss (non-transitional)', page: 'https://straße.de/', saved: 'https://strasse.de/', match: 0, expectStrength: 0, note: 'Non-transitional UTS #46 keeps xn--strae-oqa.de distinct from strasse.de' },
    { name: 'uppercase host normalized', page: 'HTTPS://SUB.ACME-BANK.EXAMPLE/', saved: 'https://other.acme-bank.example/', match: 0, expectStrength: 1 },
    { name: 'bangla idn matches itself', page: 'https://বাংলা.example/', saved: 'https://বাংলা.example/', match: 0, expectStrength: 2 },

    // Trailing dots & empty labels
    { name: 'trailing dot page vs plain saved', page: 'https://acme-bank.example./', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'plain page vs trailing dot saved', page: 'https://acme-bank.example/', saved: 'https://acme-bank.example./', match: 0, expectStrength: 0 },
    { name: 'both trailing dot exact host', page: 'https://acme-bank.example./', saved: 'https://acme-bank.example./', match: 0, expectStrength: 2 },
    { name: 'both trailing dot base domain', page: 'https://a.acme-bank.example./', saved: 'https://b.acme-bank.example./', match: 0, expectStrength: 1 },
    { name: 'double trailing dot rejected', page: 'https://acme-bank.example../', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'leading dot rejected', page: 'https://.acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },
    { name: 'empty label rejected', page: 'https://a..acme-bank.example/', saved: 'https://acme-bank.example/', match: 0, expectStrength: 0 },

    // Public & private shared hosting suffixes
    { name: 'github.io sibling sites isolated', page: 'https://alice.github.io/', saved: 'https://bob.github.io/', match: 0, expectStrength: 0 },
    { name: 'github.io same user sub matches', page: 'https://docs.alice.github.io/', saved: 'https://alice.github.io/', match: 0, expectStrength: 1 },
    { name: 'github.io bare suffix exact only', page: 'https://alice.github.io/', saved: 'https://github.io/', match: 0, expectStrength: 0 },
    { name: 'co.uk sibling sites isolated', page: 'https://alpha.co.uk/', saved: 'https://beta.co.uk/', match: 0, expectStrength: 0 },
    { name: 'co.uk same registrable matches', page: 'https://www.alpha.co.uk/', saved: 'https://shop.alpha.co.uk/', match: 0, expectStrength: 1 },
    { name: 'co.uk bare suffix does not match sub', page: 'https://alpha.co.uk/', saved: 'https://co.uk/', match: 0, expectStrength: 0 },
    { name: 'blogspot.com private suffix isolated', page: 'https://one.blogspot.com/', saved: 'https://two.blogspot.com/', match: 0, expectStrength: 0 },
    { name: 'netlify.app private suffix isolated', page: 'https://site1.netlify.app/', saved: 'https://site2.netlify.app/', match: 0, expectStrength: 0 },
    { name: 'pages.dev private suffix isolated', page: 'https://proj1.pages.dev/', saved: 'https://proj2.pages.dev/', match: 0, expectStrength: 0 },
    { name: 's3.amazonaws.com private suffix isolated', page: 'https://b1.s3.amazonaws.com/', saved: 'https://b2.s3.amazonaws.com/', match: 0, expectStrength: 0 },
    { name: 'wildcard kawasaki.jp isolated', page: 'https://a.b.kawasaki.jp/', saved: 'https://c.d.kawasaki.jp/', match: 0, expectStrength: 0 },
    { name: 'wildcard kawasaki.jp same reg', page: 'https://x.a.b.kawasaki.jp/', saved: 'https://y.a.b.kawasaki.jp/', match: 0, expectStrength: 1 },
    { name: 'exception city.kawasaki.jp', page: 'https://www.city.kawasaki.jp/', saved: 'https://portal.city.kawasaki.jp/', match: 0, expectStrength: 1 },
    { name: 'bare TLD com never matches site', page: 'https://acme.com/', saved: 'https://com/', match: 0, expectStrength: 0 },

    // http page with https login (downgrade flag)
    { name: 'http page with https saved flags downgrade', page: 'http://downgrade.example/login', saved: 'https://downgrade.example/login', match: 0, expectStrength: 2, expectDowngrade: true },
    { name: 'http page with bare saved flags downgrade', page: 'http://downgrade.example/login', saved: 'downgrade.example', match: 0, expectStrength: 2, expectDowngrade: true },
    { name: 'http page with http saved no downgrade', page: 'http://downgrade.example/login', saved: 'http://downgrade.example/login', match: 0, expectStrength: 2, expectDowngrade: false },
    { name: 'https page with http saved base domain no downgrade', page: 'https://downgrade.example/', saved: 'http://downgrade.example/', match: 0, expectStrength: 2, expectDowngrade: false },
    { name: 'https page with http saved exact rejected', page: 'https://downgrade.example/', saved: 'http://downgrade.example/', match: 3, expectStrength: 0 },
    { name: 'http page with https saved startsWith rejected', page: 'http://downgrade.example/app', saved: 'https://downgrade.example/app', match: 2, expectStrength: 0 },

    // Over-long addresses
    { name: 'label >63 chars rejected', page: `https://${longLabel}.example/`, saved: `https://${longLabel}.example/`, match: 0, expectStrength: 0 },
    { name: 'host >253 chars rejected', page: `https://${longHost}/`, saved: `https://${longHost}/`, match: 0, expectStrength: 0 },
    { name: 'exact >4096 path fails closed', page: `https://longpath.example${longPath5k}`, saved: `https://longpath.example${longPath5k}`, match: 3, expectStrength: 0 },
    { name: 'startsWith >4096 saved path fails closed', page: `https://longpath.example${longPath5k}`, saved: `https://longpath.example${longPath5k}`, match: 2, expectStrength: 0 },
    { name: 'exact >4096 hash fails closed', page: `https://longhash.example/${longHash5k}`, saved: `https://longhash.example/${longHash5k}`, match: 3, expectStrength: 0 },
    { name: 'base domain still matches with >4096 path', page: `https://longpath.example${longPath5k}`, saved: `https://longpath.example${longPath5k}`, match: 0, expectStrength: 2 },
    { name: 'startsWith saved short vs long page matches', page: `https://longpage.example/prefix${longPath5k}`, saved: 'https://longpage.example/prefix', match: 2, expectStrength: 3 },

    // Every match setting including odd values
    { name: 'match null defaults to base domain', page: 'https://app.matchnull.example/', saved: 'https://login.matchnull.example/', match: null, expectStrength: 1 },
    { name: 'match undefined defaults to base domain', page: 'https://app.matchundef.example/', saved: 'https://login.matchundef.example/', match: undefined, expectStrength: 1 },
    { name: 'match 2 startsWith matches subpath', page: 'https://sw.example/app/v2?tab=1', saved: 'https://sw.example/app', match: 2, expectStrength: 3 },
    { name: 'match 2 startsWith rejects wrong query', page: 'https://sw.example/app?a=2', saved: 'https://sw.example/app?a=1', match: 2, expectStrength: 0 },
    { name: 'match 3 exact matches full url with hash', page: 'https://ex.example/login?r=1#top', saved: 'https://ex.example/login?r=1#top', match: 3, expectStrength: 3 },
    { name: 'match 3 exact rejects different hash', page: 'https://ex.example/login?r=1#bot', saved: 'https://ex.example/login?r=1#top', match: 3, expectStrength: 0 },
    { name: 'match 3 exact rejects extra query', page: 'https://ex.example/login?r=1&x=2', saved: 'https://ex.example/login?r=1', match: 3, expectStrength: 0 },
    { name: 'match 4 regex not matched and flagged', page: 'https://regex.example/', saved: '^https://regex\\.example/.*$', match: 4, expectStrength: 0, expectRegex: true },
    { name: 'match 5 never does not match', page: 'https://never.example/', saved: 'https://never.example/', match: 5, expectStrength: 0 },
    { name: 'match -1 never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: -1, expectStrength: 0 },
    { name: 'match 6 never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: 6, expectStrength: 0 },
    { name: 'match 99 never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: 99, expectStrength: 0 },
    { name: 'match 255 never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: 255, expectStrength: 0 },
    { name: 'match 1.5 float never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: 1.5, expectStrength: 0 },
    { name: 'match string "0" never matches', page: 'https://odd.example/', saved: 'https://odd.example/', match: '0', expectStrength: 0 },
  ];
}

// --- Seeded random URL corpus generator ---
export function generateRandomCorpus(seed = SEED, itemCount = 500, pageCount = 250) {
  const rng = makeRng(seed);
  const hosts = [
    'alpha.example',
    'sub.alpha.example',
    'other.alpha.example',
    'beta.example',
    'alpha.example.evil.test',
    'evilalpha.example',
    'a.github.io',
    'b.github.io',
    'docs.a.github.io',
    'github.io',
    'shop.co.uk',
    'bank.co.uk',
    'www.shop.co.uk',
    'co.uk',
    'x.blogspot.com',
    'y.blogspot.com',
    'p1.netlify.app',
    'p2.netlify.app',
    'a.b.kawasaki.jp',
    'c.d.kawasaki.jp',
    'www.city.kawasaki.jp',
    'app.city.kawasaki.jp',
    'localhost',
    'intranet',
    '127.0.0.1',
    '192.0.2.5',
    '[::1]',
    '[2001:db8::1]',
    'münchen.de',
    'xn--mnchen-3ya.de',
    'аррӏе.com',
    'apple.com',
    'alpha.example.',
    'sub.alpha.example.',
    'a.github.io.',
    'com',
  ];
  const schemes = ['https://', 'http://', '', 'HTTPS://', 'androidapp://', 'ftp://', 'about:'];
  const ports = ['', '', '', ':80', ':443', ':8443', ':3000'];
  const paths = ['', '/', '/login', '/login/v2', '/app', '/app/settings', '/café'];
  const queries = ['', '', '?a=1', '?a=1&b=2', '?next=https://alpha.example'];
  const hashes = ['', '', '#top', '#section'];
  const matchSettings = [null, undefined, 0, 0, 0, 1, 1, 2, 2, 3, 4, 5, -1, 6, 99, 1.5, '0'];

  const savedItems = [];
  for (let i = 0; i < itemCount; i++) {
    const scheme = pick(rng, schemes);
    let uri;
    if (scheme === 'about:') {
      uri = 'about:blank';
    } else if (scheme === 'androidapp://') {
      uri = 'androidapp://com.example.test';
    } else {
      const userinfo = rng() < 0.08 ? 'user:pw@' : '';
      const host = pick(rng, hosts);
      const port = pick(rng, ports);
      const p = pick(rng, paths);
      const q = pick(rng, queries);
      const h = pick(rng, hashes);
      uri = `${scheme}${userinfo}${host}${port}${p}${q}${h}`;
    }
    const match = pick(rng, matchSettings);
    savedItems.push({ id: `rnd-${String(i).padStart(4, '0')}`, uri, match });
  }

  const pageSchemes = ['https://', 'http://', 'about:', 'file://', 'data:', 'chrome-extension://', 'blob:'];
  const pages = [];
  for (let i = 0; i < pageCount; i++) {
    const ps = pick(rng, pageSchemes);
    let pageUrl;
    if (ps === 'about:') pageUrl = 'about:blank';
    else if (ps === 'file://') pageUrl = 'file:///tmp/test.html';
    else if (ps === 'data:') pageUrl = 'data:text/html,hi';
    else if (ps === 'chrome-extension://') pageUrl = 'chrome-extension://abcdefgh/popup.html';
    else if (ps === 'blob:') pageUrl = 'blob:https://alpha.example/uuid';
    else {
      const u = rng() < 0.12 ? `${pick(rng, ['u', 'alpha.example'])}@` : '';
      const host = rng() < 0.05 ? '2130706433' : pick(rng, hosts);
      const port = pick(rng, ports);
      const p = pick(rng, paths);
      const q = pick(rng, queries);
      const h = pick(rng, hashes);
      pageUrl = `${ps}${u}${host}${port}${p}${q}${h}`;
    }
    pages.push(pageUrl);
  }

  return { seed, savedItems, pages };
}
