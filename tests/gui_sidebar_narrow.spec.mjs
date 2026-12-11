// Sidebar readability in medium-width windows (701-1200 px).
//
// FULLY INTERCEPTED: the GUI document is served from disk and every request
// the page makes is answered by this file. No daemon, no network.
//
// Run: npx playwright test tests/gui_sidebar_narrow.spec.mjs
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

const ORIGIN = 'http://x0x-gui-sidebar.test';
const AGENT = 'a1'.repeat(32);
const GROUPS = [
  { group_id: 'b1'.repeat(16), name: 'Build Jam', created_at: 3 },
  { group_id: 'b2'.repeat(16), name: 'Support', created_at: 2 },
  { group_id: 'b3'.repeat(16), name: 'Token Talk', created_at: 1 },
];
const CONTACTS = [
  { agent_id: 'c1'.repeat(32), label: 'Example Contact', trust_level: 'Known', last_seen: 1 },
];

const ROUTES = {
  'GET /agent': { ok: true, agent_id: AGENT, machine_id: 'd1'.repeat(32), user_id: '' },
  'GET /groups': { ok: true, groups: GROUPS },
  'GET /contacts': { ok: true, contacts: CONTACTS },
};

async function mountGui(page, width) {
  await page.setViewportSize({ width, height: 800 });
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
  await page.waitForFunction(() => typeof window.toggleSidebar === 'function');
  // The session overlay can cover the page when the stub has no session
  // route; it is not part of these controls.
  await page.addStyleTag({ content: '#session-overlay{display:none!important}' });
  // `S` is a script-level const, so it is reached by name, not on window.
  await page.evaluate(({ groups, contacts }) => {
    S.set('groups', groups);
    S.set('contacts', contacts);
    renderSidebar();
  }, { groups: GROUPS, contacts: CONTACTS });
}

const spaceRow = (page, name) => page.locator('#sb-spaces .sb-item', { hasText: name });
const mainLeft = (page) => page.evaluate(() => document.getElementById('main').getBoundingClientRect().left);

test('medium window: the toggle opens the full sidebar over the chat, and it can close again', async ({ page }) => {
  await mountGui(page, 1000);

  // Starts as the icon strip: space names are hidden.
  await expect(spaceRow(page, 'Build Jam').locator('span:not(.dot)')).toBeHidden();
  const before = await mainLeft(page);
  const btn = page.locator('.sb-collapse');
  await expect(btn).toHaveAttribute('aria-expanded', 'false');

  await btn.click();
  await expect(spaceRow(page, 'Build Jam').locator('span:not(.dot)')).toBeVisible();
  await expect(page.locator('#sb-name')).toBeVisible();
  await expect(btn).toHaveAttribute('aria-expanded', 'true');
  const box = await page.locator('#sidebar').boundingBox();
  expect(box.width).toBeGreaterThan(200);
  // The chat is not squashed or moved.
  expect(await mainLeft(page)).toBe(before);

  // Esc closes it.
  await page.keyboard.press('Escape');
  await expect(spaceRow(page, 'Build Jam').locator('span:not(.dot)')).toBeHidden();

  // A click outside closes it.
  await btn.click();
  await expect(spaceRow(page, 'Support').locator('span:not(.dot)')).toBeVisible();
  await page.mouse.click(900, 400);
  await expect(spaceRow(page, 'Support').locator('span:not(.dot)')).toBeHidden();

  // Choosing a destination closes it.
  await btn.click();
  await page.locator('#sidebar .sb-item[title="About"]').click();
  await expect(spaceRow(page, 'Support').locator('span:not(.dot)')).toBeHidden();
});

test('medium window: an open sidebar stays open after a reload', async ({ page }) => {
  await mountGui(page, 1000);
  await page.locator('.sb-collapse').click();
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => typeof window.toggleSidebar === 'function');
  await expect(page.locator('#app')).toHaveClass(/sb-expanded/);
});

test('every sidebar item has a hover label', async ({ page }) => {
  await mountGui(page, 1000);
  await page.evaluate((gid) => { window.navigateSpace(gid, 'chat'); }, GROUPS[0].group_id);
  const missing = await page.evaluate(() =>
    [...document.querySelectorAll('#sidebar .sb-item')]
      .filter((el) => !(el.getAttribute('title') || '').trim())
      .map((el) => el.textContent.trim()));
  expect(missing, `items without a title: ${JSON.stringify(missing)}`).toEqual([]);
  await expect(spaceRow(page, 'Token Talk')).toHaveAttribute('title', 'Token Talk');
});

test('wide window: the toggle still collapses and expands in place', async ({ page }) => {
  await mountGui(page, 1400);
  const before = await mainLeft(page);
  await page.locator('.sb-collapse').click();
  await expect(page.locator('#app')).toHaveClass(/collapsed/);
  await expect(page.locator('#app')).not.toHaveClass(/sb-expanded/);
  await page.waitForFunction((b) => document.getElementById('main').getBoundingClientRect().left < b, before);
  await page.locator('.sb-collapse').click();
  await expect(page.locator('#app')).not.toHaveClass(/collapsed/);
});

test('phone window: the drawer shows names', async ({ page }) => {
  await mountGui(page, 600);
  await page.locator('#hamburger').click();
  await expect(spaceRow(page, 'Build Jam').locator('span:not(.dot)')).toBeVisible();
});
