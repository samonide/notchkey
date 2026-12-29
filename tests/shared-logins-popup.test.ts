import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildRecentList,
  closedOrgNoticeParts,
  esc,
  formatItemSubtitle,
  formatOrgList,
  getClosedOrganisations,
  groupItemsByTab,
  headingLetter,
  isClosedSharedItem,
  noSeeFieldText,
  noSeeText,
  resolveSearchListItems,
} from '../src/popup/home-helpers.js';
import type { SharedOrganisationSummary, VaultItemSummary } from '../src/types/vault.js';

function makeItem(overrides: Partial<VaultItemSummary> & { id: string }): VaultItemSummary {
  return {
    type: 1,
    name: 'Example',
    username: 'user@example.test',
    host: 'example.test',
    ...overrides,
  };
}

describe('shared logins popup helpers', () => {
  it('includes open shared logins in Recent and excludes closed or errored ones', () => {
    const personal = makeItem({ id: 'p1', name: 'Personal' });
    const sharedOpen = makeItem({
      id: 's1',
      name: 'Grafana',
      username: 'admin',
      host: 'grafana.lab.example',
      shared: true,
      organisation: 'Holt Homelab',
    });
    const sharedClosed = makeItem({
      id: 's2',
      name: 'Shared item',
      username: '',
      host: '',
      shared: true,
      organisation: 'Broken Org',
      sharedState: 'closed',
      error: "Can't open shared logins from Broken Org. Try syncing.",
    });
    const damaged = makeItem({
      id: 'd1',
      name: 'Damaged',
      error: 'Can’t read this item.',
    });
    const itemsById = new Map<string, VaultItemSummary>([
      [personal.id, personal],
      [sharedOpen.id, sharedOpen],
      [sharedClosed.id, sharedClosed],
      [damaged.id, damaged],
    ]);

    const recent = buildRecentList(itemsById, ['s1', 's2', 'd1', 'p1'], new Set());
    assert.deepEqual(
      recent.map((i) => i.id),
      ['s1', 'p1'],
    );
  });

  it('shows username/host subtitle for open shared logins and hides it for closed ones', () => {
    const sharedOpen = makeItem({
      id: 's1',
      name: 'Grafana',
      username: 'admin',
      host: 'grafana.lab.example',
      shared: true,
      organisation: 'Holt Homelab',
    });
    const sharedHostMatch = makeItem({
      id: 's2',
      name: 'Payments',
      username: 'accounts@studio.example',
      host: 'stripe.com',
      shared: true,
      organisation: 'Tidewater Studio',
    });
    const sharedClosed = makeItem({
      id: 's3',
      name: 'Shared item',
      username: '',
      host: '',
      shared: true,
      sharedState: 'closed',
      error: "Can't open shared logins. Try syncing.",
    });

    assert.equal(formatItemSubtitle(sharedOpen, ''), 'admin');
    assert.equal(formatItemSubtitle(sharedHostMatch, 'stripe'), 'stripe.com');
    assert.equal(formatItemSubtitle(sharedClosed, ''), '');
    assert.equal(isClosedSharedItem(sharedOpen), false);
    assert.equal(isClosedSharedItem(sharedClosed), true);
  });

  it('excludes closed shared items from tabs and search results while keeping open shared logins', () => {
    const sharedOpen = makeItem({
      id: 's1',
      name: 'Backblaze',
      shared: true,
      organisation: 'Holt Homelab',
      favorite: true,
    });
    const sharedClosed = makeItem({
      id: 's2',
      name: 'Shared item',
      shared: true,
      sharedState: 'closed',
      error: "Can't open shared logins. Try syncing.",
    });
    const personal = makeItem({ id: 'p1', name: 'Fastmail' });

    const groups = groupItemsByTab([sharedOpen, sharedClosed, personal]);
    assert.deepEqual(
      groups.logins.map((i) => i.id),
      ['s1', 'p1'],
    );
    assert.deepEqual(
      groups.fav.map((i) => i.id),
      ['s1'],
    );

    const byId = new Map([
      [sharedOpen.id, sharedOpen],
      [sharedClosed.id, sharedClosed],
      [personal.id, personal],
    ]);
    const searchItems = resolveSearchListItems(
      byId,
      [
        { id: 's1', siteStrength: 0, httpDowngrade: false, unsupportedRegex: false, searchScore: 10 },
        { id: 's2', siteStrength: 0, httpDowngrade: false, unsupportedRegex: false, searchScore: 5 },
      ],
      'ready',
    );
    assert.deepEqual(
      searchItems.map((i) => i.id),
      ['s1'],
    );

    assert.equal(headingLetter(sharedOpen.name), 'B');
  });

  it('formats closed organisation list and notices matching the design', () => {
    assert.equal(formatOrgList(['Holt Homelab']), 'Holt Homelab');
    assert.equal(
      formatOrgList(['Holt Homelab', 'Tidewater Studio']),
      'Holt Homelab and Tidewater Studio',
    );
    assert.equal(formatOrgList(['A', 'B', 'C']), '3 organisations');

    const oneBefore = closedOrgNoticeParts(['Holt Homelab'], false);
    assert.equal(oneBefore.title, '');
    assert.equal(oneBefore.body, 'Can’t open shared logins from Holt Homelab. Try\u00a0syncing.');
    assert.equal(oneBefore.showSync, true);

    const oneAfter = closedOrgNoticeParts(['Holt Homelab'], true);
    assert.equal(oneAfter.title, 'Can’t open shared logins from Holt Homelab.');
    assert.equal(oneAfter.body, 'Syncing didn’t help. Ask whoever runs Holt Homelab.');
    assert.equal(oneAfter.showSync, false);

    const threeAfter = closedOrgNoticeParts(['A', 'B', 'C'], true);
    assert.equal(threeAfter.title, 'Can’t open shared logins from 3 organisations.');
    assert.equal(threeAfter.body, 'Syncing didn’t help. Ask whoever runs them.');
    assert.equal(threeAfter.showSync, false);

    const orgs: SharedOrganisationSummary[] = [
      { id: '1', name: 'Open Org', state: 'open' },
      { id: '2', name: 'Förderverein <Musikschule>', state: 'closed', message: 'closed' },
    ];
    assert.deepEqual(getClosedOrganisations(orgs), ['Förderverein <Musikschule>']);
    assert.equal(
      esc(getClosedOrganisations(orgs)[0]!),
      'Förderverein &lt;Musikschule&gt;',
    );

    const namelessPlusOrphan: SharedOrganisationSummary[] = [
      { id: 'org-empty', name: '', state: 'closed', message: 'closed' },
      { id: '__shared_closed__', name: '', state: 'closed', message: 'closed' },
    ];
    assert.deepEqual(getClosedOrganisations(namelessPlusOrphan), ['your organisation']);
    assert.equal(formatOrgList(getClosedOrganisations(namelessPlusOrphan)), 'your organisation');
  });

  it('formats hidden password and field messages matching the design', () => {
    assert.equal(
      noSeeText('Tidewater Studio'),
      'You can fill this password, but Tidewater Studio doesn’t let you see or copy it.',
    );
    assert.equal(
      noSeeText(''),
      'You can fill this password, but this organisation doesn’t let you see or copy it.',
    );
    assert.equal(
      noSeeFieldText('Tidewater Studio'),
      'Tidewater Studio doesn’t let you see this.',
    );
    assert.equal(noSeeFieldText(''), 'This organisation doesn’t let you see this.');
  });
});
