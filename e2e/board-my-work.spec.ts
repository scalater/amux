// FHL-788C S4: a member opens "Waiting on me" and sees the needs-you card
// that waits on them, with what it waits on. Real server, no stubs: the owner
// invites a member, hands a card to them, parks it in needs-you, and the
// member's own board answers for the member, not for the owner.
import { test, expect } from './fixtures';
import type { Page } from '@playwright/test';

async function settle(page: Page): Promise<void> {
  await page.waitForFunction(() => typeof (window as any).switchView === 'function'
    && typeof (window as any).fetchBoard === 'function', null, { timeout: 30_000 });
}

test('a member sees the needs-you card that waits on them under Waiting on me', async ({ page: owner, browser, request }) => {
  test.setTimeout(120_000);
  await owner.addInitScript(() => { localStorage.setItem('amux_walkthrough_done', '1'); localStorage.setItem('amux_col_collapsed', '[]'); });
  await owner.goto('/');
  await settle(owner);
  const ownerToken = await owner.evaluate(() => (window as any)._AMUX_AUTH_TOKEN as string);
  const ownerHeaders = { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' };

  // One member per run: specs share each project's server and run in
  // parallel, so a fixed address lets one spec's cleanup remove another's member.
  const who = `dana-${test.info().parallelIndex}-${test.info().repeatEachIndex}-${Date.now().toString(36)}`;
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
  const cards: string[] = [];
  try {
    await member.addInitScript(() => { localStorage.setItem('amux_walkthrough_done', '1'); localStorage.setItem('amux_col_collapsed', '[]'); });
    await member.goto(inviteUrl);
    await member.locator('#name').fill('Ben');
    await Promise.all([
      member.waitForURL((url) => url.pathname === '/'),
      member.getByRole('button', { name: 'Join workspace' }).click(),
    ]);
    await settle(member);

    const make = async (title: string) => {
      const r = await request.post('/api/board', { headers: ownerHeaders, data: { title, status: 'todo' } });
      expect(r.ok()).toBeTruthy();
      const id = (await r.json()).id as string;
      cards.push(id);
      return id;
    };
    const waiting = await make('Needs an answer from the member (FHL-788C S4)');
    const other = await make('Owner card, not waiting on the member (FHL-788C S4)');

    const handed = await request.post(`/api/board/${encodeURIComponent(waiting)}/assignee`, {
      headers: ownerHeaders,
      data: { assignee: email },
    });
    expect(handed.status(), await handed.text()).toBe(200);
    const parked = await request.patch(`/api/board/${encodeURIComponent(waiting)}`, {
      headers: ownerHeaders,
      data: {
        status: 'needsyou',
        ask_actor: `member:${email}`,
        ask_type: 'decision',
        ask_question: 'Which plan should the import use?',
        ask_unblocks: 'The member names the plan on the card.',
      },
    });
    expect(parked.ok(), await parked.text()).toBeTruthy();

    await member.evaluate(() => (window as any).switchView('board'));
    await member.evaluate(() => (window as any).fetchBoard());
    await member.evaluate(() => (window as any)._boardApplyView('_waitme'));
    const card = member.locator(`.board-card[data-id="${waiting}"]`).first();
    await expect(card).toBeVisible();
    await expect(card.locator('.board-card-waits')).toHaveText(`waiting on ${who}`);
    await expect(member.locator(`.board-card[data-id="${other}"]`)).toHaveCount(0);
  } finally {
    for (const id of cards) await request.delete(`/api/board/${encodeURIComponent(id)}`, { headers: ownerHeaders });
    const members = await (await request.get('/api/org/members', { headers: ownerHeaders })).json().catch(() => []);
    for (const m of (Array.isArray(members) ? members : members.members || [])) {
      if (m.email === email) await request.delete(`/api/org/members/${encodeURIComponent(m.id)}`, { headers: ownerHeaders });
    }
    await memberContext.close();
  }
});
