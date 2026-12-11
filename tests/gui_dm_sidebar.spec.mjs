// Sidebar "Direct Messages" list with many contacts.
//
// FULLY INTERCEPTED: the GUI document is served from disk and every request
// the page makes is answered by this file. No daemon, no network.
//
// Run: npx playwright test tests/gui_dm_sidebar.spec.mjs
//
// X0X_GUI_HTML_PATH re-points the controls at another copy of the GUI (for
// example the pre-patch file from git) to confirm that they fail without the
// fix.

import { test, expect } from 'playwright/test';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const GUI_HTML = readFileSync(
  process.env.X0X_GUI_HTML_PATH || join(HERE, '..', 'crates', 'x0x-gui', 'assets', 'x0x-gui.html'),
  'utf8',
);

const chromeCandidates = [
  process.env.CHROME_BIN,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);
const executablePath = chromeCandidates.find((p) => {
  try { return existsSync(p); } catch { return false; }
});
if (executablePath) test.use({ launchOptions: { executablePath } });

const ORIGIN = 'http://x0x-gui-dm-sidebar.test';
const AGENT = 'a1'.repeat(32);
const id = (i) => (i + 16).toString(16).padStart(2, '0').repeat(32);
// 60 contacts. Contact 0 was seen most recently, contact 59 longest ago.
const CONTACTS = Array.from({ length: 60 }, (_, i) => ({
  agent_id: id(i),
  label: `Contact ${String(i).padStart(2, '0')}`,
  trust_level: 'Known',
  last_seen: 10_000 - i,
}));
CONTACTS[5].trust_level = 'Blocked';
const QUIET = CONTACTS[45]; // has an old conversation, not seen for a while
const UNREAD = CONTACTS[50]; // sent a message we have not read yet

const ROUTES = {
  'GET /agent': { ok: true, agent_id: AGENT, machine_id: 'd1'.repeat(32), user_id: '' },
  'GET /groups': { ok: true, groups: [] },
  'GET /contacts': { ok: true, contacts: CONTACTS },
};

async function mountGui(page, { history = true } = {}) {
  await page.setViewportSize({ width: 1400, height: 900 });
  if (history) {
    await page.addInitScript(({ quiet, unread }) => {
      localStorage.setItem('x0x_v2_dm_' + quiet,
        JSON.stringify([{ text: 'see you at the meetup', sender_id: quiet, timestamp: 1000, own: false }]));
      localStorage.setItem('x0x_v2_unread_' + unread, '2');
    }, { quiet: QUIET.agent_id, unread: UNREAD.agent_id });
  }
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== ORIGIN) return route.abort();
    if (url.pathname === '/gui') {
      return route.fulfill({ status: 200, contentType: 'text/html', body: GUI_HTML });
    }
    const hit = ROUTES[`${route.request().method()} ${url.pathname}`];
    return route.fulfill({
      status: hit ? 200 : 404,
      contentType: 'application/json',
      body: JSON.stringify(hit || { ok: false, error: 'no fixture' }),
    });
  });
  await page.goto(`${ORIGIN}/gui?token=test-session-token`, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => typeof window.renderSidebar === 'function');
  await page.addStyleTag({ content: '#session-overlay{display:none!important}' });
  // `S` is a script-level const, so it is reached by name, not on window.
  await page.evaluate((contacts) => { S.set('contacts', contacts); renderSidebar(); }, CONTACTS);
}

const dmRows = (page) => page.locator('#sb-dms .sb-item');

test('a quiet contact with a conversation, and an unread one, stay in the list', async ({ page }) => {
  await mountGui(page);
  const texts = await dmRows(page).allInnerTexts();
  // Unread first, with its badge; then the older conversation.
  expect(texts[0]).toContain('Contact 50');
  expect(texts[0]).toContain('2');
  expect(texts[1]).toContain('Contact 45');
  // Then recently seen contacts fill the list to 20 rows; blocked is left out.
  expect(texts.slice(0, 20).some((t) => t.includes('Contact 05'))).toBe(false);
  expect(texts.slice(0, 20).filter((t) => /Contact \d\d/.test(t))).toHaveLength(20);
  // 59 not blocked, 20 shown: the last row says how many more there are.
  expect(texts[20]).toContain('All contacts (39 more)');
  await dmRows(page).nth(20).click();
  await expect.poll(() => page.evaluate(() => S.get('view'))).toBe('people');
});

test('a contact that gets its first message joins the list', async ({ page }) => {
  await mountGui(page, { history: false });
  await expect(dmRows(page).filter({ hasText: 'Contact 40' })).toHaveCount(0);
  await page.evaluate((aid) => {
    addDmMsg(aid, { text: 'hello', sender_id: aid, timestamp: Date.now(), own: false });
    renderSidebar();
  }, CONTACTS[40].agent_id);
  await expect(dmRows(page).first()).toContainText('Contact 40');
});

test('the contact detail has a Message button that opens the conversation', async ({ page }) => {
  await mountGui(page, { history: false });
  const target = CONTACTS[30];
  await page.evaluate((aid) => showAgentDetail(aid), target.agent_id);
  await page.getByRole('button', { name: /Message/ }).click();
  await expect.poll(() => page.evaluate(() => [S.get('view'), S.get('dmTarget')]))
    .toEqual(['dm', target.agent_id]);
  await expect(dmRows(page).filter({ hasText: 'Contact 30' })).toHaveClass(/active/);
});

test('a blocked contact has no Message button', async ({ page }) => {
  await mountGui(page, { history: false });
  await page.evaluate((aid) => showAgentDetail(aid), CONTACTS[5].agent_id);
  await expect(page.locator('#detail-panel, .detail-header').first()).toBeVisible();
  await expect(page.getByRole('button', { name: /Message/ })).toHaveCount(0);
});
