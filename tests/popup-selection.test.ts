import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { shouldKeepViewOnSync } from '../src/popup/home-helpers.js';
import { HomeSelection } from '../src/popup/home-selection.js';

type Place = 'site' | 'list' | 'search';

function home(place: Place) {
  const rows = { site: ['s1', 's2', 's3'], list: ['l1', 'l2', 'l3'], search: ['r1', 'r2', 'r3'] };
  const selection = new HomeSelection({
    searching: () => place === 'search',
    siteIds: () => rows.site,
    listIds: () => (place === 'search' ? rows.search : rows.list),
  });
  return { rows, selection };
}

/** Highlights the second row of a place with the arrow keys. */
function highlightSecond(place: Place) {
  const h = home(place);
  h.selection.reconcile(); // A search starts on its first result
  const steps = { site: 1, list: 4, search: 1 }[place];
  for (let i = 0; i < steps; i++) h.selection.move(1);
  const itemId = h.rows[place][1]!;
  assert.equal(h.selection.target?.itemId, itemId);
  return { ...h, itemId };
}

const changes = {
  'a login above removed': (ids: string[]) => ids.slice(1),
  'a login above added': (ids: string[]) => ['new', ...ids],
  'the chosen login removed': (ids: string[]) => [ids[0]!, ids[2]!],
};

describe('Chosen login after a sync behind another screen', () => {
  for (const screen of ['item', 'settings', 'generator']) {
    for (const place of ['site', 'list', 'search'] as const) {
      for (const [name, change] of Object.entries(changes)) {
        it(`${screen} on top, highlight in ${place}, ${name}`, () => {
          assert.ok(shouldKeepViewOnSync(screen, 'unlocked'));
          const { rows, selection, itemId } = highlightSecond(place);
          const copyBefore = selection.siteLogin();
          rows[place] = change(rows[place]);
          selection.reconcile();

          const section = place === 'site' ? 'site' : 'list';
          if (rows[place].includes(itemId)) {
            assert.deepEqual(selection.target, { section, itemId });
            assert.deepEqual(selection.enterTarget(), { section, itemId });
            if (place === 'site') assert.equal(selection.siteLogin(), itemId);
          } else if (place === 'search') {
            assert.deepEqual(selection.target, { section, itemId: 'r1' });
            assert.deepEqual(selection.enterTarget(), { section, itemId: 'r1' });
          } else {
            // Nothing is highlighted, so Enter and Copy both use the site login (first when gone).
            const fallback = place === 'list' ? copyBefore : 's1';
            assert.equal(selection.target, null);
            assert.deepEqual(selection.enterTarget(), { section: 'site', itemId: fallback });
            assert.equal(selection.siteLogin(), fallback);
          }
          if (place === 'list') assert.equal(selection.siteLogin(), copyBefore);
        });
      }
    }
  }

  it('follows a login that moves between the site logins and the list', () => {
    const up = highlightSecond('list');
    up.rows.site.push('l2');
    up.rows.list = ['l1', 'l3'];
    up.selection.reconcile();
    assert.deepEqual(up.selection.enterTarget(), { section: 'site', itemId: 'l2' });
    assert.equal(up.selection.siteLogin(), 'l2');

    const down = highlightSecond('site');
    down.rows.site = [];
    down.rows.list.push('s2');
    down.selection.reconcile();
    assert.deepEqual(down.selection.enterTarget(), { section: 'list', itemId: 's2' });
  });

  it('keeps the login Copy uses when a new one lands above it', () => {
    const { rows, selection } = home('site');
    assert.equal(selection.siteLogin(), 's1');
    rows.site = ['new', ...rows.site];
    selection.reconcile();
    assert.equal(selection.siteLogin(), 's1');
    assert.equal(selection.target, null);
  });

  it('resets the chosen site login after visiting a site with no logins', () => {
    const { rows, selection } = home('site');
    selection.choose({ section: 'site', itemId: 's2' });
    assert.equal(selection.siteLogin(), 's2');
    rows.site = [];
    selection.reconcile();
    assert.equal(selection.siteLogin(), null);
    rows.site = ['s1', 's2', 's3'];
    selection.reconcile();
    assert.equal(selection.siteLogin(), 's1');
    assert.deepEqual(selection.enterTarget(), { section: 'site', itemId: 's1' });
  });

  it('arrow keys stop at both ends, and step off the rows only without site logins', () => {
    const plain = home('site').selection;
    plain.move(1);
    assert.equal(plain.target?.itemId, 's2', 'the first login is already chosen');
    for (let i = 0; i < 9; i++) plain.move(1);
    assert.equal(plain.target?.itemId, 'l3');
    for (let i = 0; i < 9; i++) plain.move(-1);
    assert.equal(plain.target?.itemId, 's1');
    const other = home('site');
    other.rows.site = [];
    other.selection.move(1);
    assert.equal(other.selection.target?.itemId, 'l1');
    other.selection.move(-1);
    assert.equal(other.selection.target, null);
    const search = home('search').selection;
    for (let i = 0; i < 9; i++) search.move(-1);
    assert.equal(search.target?.itemId, 'r1');
  });
});
