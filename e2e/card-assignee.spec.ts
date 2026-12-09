// FHL-788B S5: a card handed to another member of the cell shows that member
// on its face. Real server, no stubs: the owner invites a member, the member
// joins, the owner hands a card to them, and the board shows their name.
import { test, expect } from './fixtures';
import type { Page } from '@playwright/test';

async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => typeof (window as any).switchView === 'function'
    && typeof (window as any).fetchBoard === 'function', null, { timeout: 30_000 });
}

test('a card handed to a member shows that member on the card face', async ({ page: owner, browser, request }) => {
  test.setTimeout(120_000);
  await owner.addInitScript(() => { localStorage.setItem('amux_walkthrough_done', '1'); localStorage.setItem('amux_col_collapsed', '[]'); });
  await owner.goto('/');
  await settle(owner);
  const ownerToken = await owner.evaluate(() => (window as any)._AMUX_AUTH_TOKEN as string);
  const ownerHeaders = { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' };

  // A member of this cell: invited by the owner, joined in their own browser.
  // One member per run: specs share each project's server and run in
  // parallel, so a fixed address lets one spec's cleanup remove another's member.
  const who = `ben-${test.info().parallelIndex}-${test.info().repeatEachIndex}-${Date.now().toString(36)}`;
  const email = `${who}@example.test`;
  const invite = await request.post('/api/org/invites', {
    headers: ownerHeaders,
    data: { email, scope_level: 'global', grant_host_access: true },
  });
  expect(invite.status()).toBe(201);
  const inviteBody = await invite.json();
  const inviteUrl: string = inviteBody.url || inviteBody.link || `/invite/${inviteBody.token}`;
  const memberContext = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block' });
  const member = await memberContext.newPage();
  let cardId = '';
  try {
    await member.goto(inviteUrl);
    await member.locator('#name').fill('Ben');
    await Promise.all([
      member.waitForURL((url) => url.pathname === '/'),
      member.getByRole('button', { name: 'Join workspace' }).click(),
    ]);

    const created = await request.post('/api/board', {
      headers: ownerHeaders,
      data: { title: 'Card to hand over (FHL-788B S5)', status: 'todo' },
    });
    expect(created.ok()).toBeTruthy();
    cardId = (await created.json()).id;

    const handed = await request.post(`/api/board/${encodeURIComponent(cardId)}/assignee`, {
      headers: ownerHeaders,
      data: { assignee: email },
    });
    expect(handed.status(), await handed.text()).toBe(200);
    expect((await handed.json()).assignee).toBe(`member:${email}`);

    await owner.evaluate(() => (window as any).switchView('board'));
    await owner.evaluate(() => (window as any).fetchBoard());
    const face = owner.locator(`.board-card[data-id="${cardId}"] .board-card-assignee`).first();
    await expect(face).toHaveText(who);
    await expect(face).toHaveAttribute('title', new RegExp(email.replace(/\./g, '\\.')));

    // The card detail names the same member in its header box, read-only,
    // without opening Edit; the Details facts repeat it.
    await owner.evaluate((id) => (window as any).openBoardDetail(id), cardId);
    const header = owner.locator('#bd-record-summary .bd-record-properties');
    await expect(header.locator('.bd-prop-assignee b')).toHaveText(email);
    await expect(header.locator('.bd-prop-requester')).toContainText('Requested by');
    await expect(owner.locator('#bd-meta .bd-fact-assignee')).toHaveText(`Assigned to ${email}`);
  } finally {
    if (cardId) await request.delete(`/api/board/${encodeURIComponent(cardId)}`, { headers: ownerHeaders });
    const members = await (await request.get('/api/org/members', { headers: ownerHeaders })).json().catch(() => []);
    for (const m of (Array.isArray(members) ? members : members.members || [])) {
      if (m.email === email) await request.delete(`/api/org/members/${encodeURIComponent(m.id)}`, { headers: ownerHeaders });
    }
    await memberContext.close();
  }
});
