#!/usr/bin/env node
// END-TO-END (scalater fork, FHL-727 F1): with single sign-on set up, a
// signed-out person who opens the dashboard goes to the provider on their
// own, sees nothing stale on the way, and never loops when the provider
// refuses. Against a private amux (own home, port and tmux socket) that
// serves this machine's browser as a remote one, and a mock OpenID provider
// written here that can answer like the factory hub: a 403 page at the
// provider, with no redirect back, for a viewer or a non-member.
//
//   a. without SSO nothing changes: a page load gets the dashboard;
//   b. /sso/available tells a signed-out browser to go (auto) and a signed-in
//      one to stay; it names nothing but the provider;
//   c. a signed-out page load is sent to /sso/login?auto=1 (keeping the deep
//      link) with no dashboard in the response; the service worker's fetch,
//      a fetch with no metadata, the owner's bearer and ?sso=off are not;
//   d. a provider that refuses (the hub's 403 page) is reached ONCE however
//      often the person reloads; after that /sso/login?auto=1 shows a "no
//      access" page with the manual button, which still goes;
//   e. a sign-in the cell refuses (not a member) shows its page, offers a
//      retry, and the next load does not leave again;
//   f. an invited member signs in in one trip and lands on the deep link;
//      with a live session nothing redirects;
//   g. signing out sets the hold, so the provider's session does not sign the
//      person straight back in: the next load shows "You are signed out";
//   h. an expired session is sent to sign in again;
//   i. in Chromium: a cold load signs in on its own and the dashboard opens;
//      a browser whose session ended never shows the dashboard (body hidden)
//      before it leaves for the provider; a refusing provider stops at the
//      no-access page; a session that ends while the page is open leaves too;
//      ?sso=off shows the dashboard's own sign-in;
//   j. the counters say what ran.
//
// Usage: AMUX_CHAOS_BINARY=<amux-server> node e2e/chaos/sso-auto-redirect.mjs
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import crypto from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {chromium} from 'playwright';
import {startAmux} from './harness.mjs';

const checks = [];
const check = (name, ok, detail) => {
  checks.push({name, ok: !!ok});
  if (!ok) throw Error(name + ': ' + JSON.stringify(detail).slice(0, 2000));
  console.log('ok -', name);
};
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── The mock OpenID provider ────────────────────────────────────────────────
const idpKey = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
const jwk = {...idpKey.publicKey.export({format: 'jwk'}), kid: 'idp1', alg: 'RS256', use: 'sig'};
const b64u = b => Buffer.from(b).toString('base64url');
const sign = claims => {
  const h = b64u(JSON.stringify({alg: 'RS256', typ: 'JWT', kid: 'idp1'}));
  const p = b64u(JSON.stringify(claims));
  return `${h}.${p}.${crypto.sign('sha256', Buffer.from(`${h}.${p}`), idpKey.privateKey).toString('base64url')}`;
};
const CLIENT_ID = 'amux-e2e', CLIENT_SECRET = 'e2e-client-secret';
const HUB_403 = 'You do not have access to this project.';
// mode: good (code back), hub403 (the hub's page, no redirect), deny (error back).
const idp = {user: null, mode: 'good', codes: new Map(), authorizeSeen: []};
let ISSUER = '';
const server = http.createServer((req, res) => {
  const u = new URL(req.url, ISSUER);
  const json = (s, v) => { res.writeHead(s, {'Content-Type': 'application/json'}); res.end(JSON.stringify(v)); };
  if (u.pathname === '/.well-known/openid-configuration') {
    return json(200, {issuer: ISSUER, authorization_endpoint: ISSUER + '/authorize', token_endpoint: ISSUER + '/token',
      jwks_uri: ISSUER + '/jwks', response_types_supported: ['code'], code_challenge_methods_supported: ['S256']});
  }
  if (u.pathname === '/jwks') return json(200, {keys: [jwk]});
  if (u.pathname === '/authorize') {
    const q = Object.fromEntries(u.searchParams);
    idp.authorizeSeen.push(q);
    if (idp.mode === 'hub403') {
      res.writeHead(403, {'Content-Type': 'text/html'});
      return res.end(`<!doctype html><title>No access</title><h1>403</h1><p id=hub>${HUB_403}</p>`);
    }
    const back = new URL(q.redirect_uri);
    if (idp.mode === 'deny') {
      back.searchParams.set('error', 'access_denied');
    } else {
      const code = crypto.randomBytes(16).toString('hex');
      idp.codes.set(code, {...q, user: idp.user});
      back.searchParams.set('code', code);
    }
    back.searchParams.set('state', q.state);
    res.writeHead(302, {Location: back.toString()}); return res.end();
  }
  if (u.pathname === '/token' && req.method === 'POST') {
    let buf = ''; req.on('data', c => buf += c);
    req.on('end', () => {
      const f = Object.fromEntries(new URLSearchParams(buf));
      const c = idp.codes.get(f.code); idp.codes.delete(f.code);
      if (!c) return json(400, {error: 'invalid_grant'});
      if (f.client_id !== CLIENT_ID || f.client_secret !== CLIENT_SECRET) return json(401, {error: 'invalid_client'});
      const want = crypto.createHash('sha256').update(f.code_verifier || '').digest('base64url');
      if (want !== c.code_challenge) return json(400, {error: 'invalid_grant', why: 'pkce'});
      const now = Math.floor(Date.now() / 1000);
      json(200, {token_type: 'Bearer', expires_in: 300, id_token: sign({iss: ISSUER, aud: CLIENT_ID, sub: 'sub-' + c.user.email,
        iat: now, exp: now + 300, nonce: c.nonce, email: c.user.email, email_verified: true, name: c.user.name || ''})});
    });
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
ISSUER = `http://127.0.0.1:${server.address().port}`;

// ── amux ────────────────────────────────────────────────────────────────────
const amux = await startAmux({binary: process.env.AMUX_CHAOS_BINARY, env: {
  RUST_LOG: 'info', AMUX_BOARD_DRIVE_SECS: '0', AMUX_AUTOFIX_SECS: '0', AMUX_GHOST_RESCUE_SECS: '0',
  AMUX_MODEL_CATALOG_REFRESH_SECS: '0', AMUX_VAULT_KEYSTORE: 'file',
  // This machine's browser is a remote one here: no loopback trust in the
  // shell or the API, the way a person on another computer meets the cell.
  AMUX_RS_SHELL_AS_REMOTE: '1', AMUX_RS_NO_LOOPBACK_BYPASS: '1',
}});
const ownerToken = () => fs.readFileSync(path.join(amux.home, 'auth_token'), 'utf8').trim();
const OWNER = () => ({Authorization: 'Bearer ' + ownerToken()});
const db = (sql, args = []) => JSON.parse(execFileSync('python3', ['-I', '-c',
  'import json,sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=30); c.row_factory=sqlite3.Row; r=c.execute(sys.argv[2],json.loads(sys.argv[3])); print(json.dumps([dict(x) for x in r.fetchall()])); c.commit()',
  path.join(amux.home, 'amux.db'), sql, JSON.stringify(args)], {encoding: 'utf8'}));
const raw = (method, url, {headers = {}, body} = {}) => new Promise((resolve, reject) => {
  const mod = url.startsWith('https:') ? https : http;
  const data = body === undefined ? undefined : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  const r = mod.request(url, {method, rejectUnauthorized: false, timeout: 20000,
    headers: {...(data ? {'Content-Length': data.length} : {}), ...headers}}, res => {
    let buf = ''; res.on('data', c => buf += c);
    res.on('end', () => { let j = null; try { j = JSON.parse(buf); } catch {} resolve({status: res.statusCode, headers: res.headers, text: buf, body: j}); });
  });
  r.on('error', reject); if (data) r.write(data); r.end();
});

/** A browser's cookie jar and page loads, at the HTTP level. */
class Browser {
  constructor() { this.jar = new Map(); }
  cookie() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  take(r) {
    for (const c of r.headers['set-cookie'] || []) {
      const [pair, ...attrs] = c.split(';');
      const [k, v] = pair.split('=');
      if (attrs.some(a => /^\s*max-age=0\s*$/i.test(a)) || v === '') this.jar.delete(k.trim()); else this.jar.set(k.trim(), v);
    }
    return r;
  }
  /** One page load: a top-level navigation, as Chromium and Safari send it. */
  async nav(url, extra = {}) {
    const full = url.startsWith('http') ? url : amux.base + url;
    const sameSite = full.startsWith(amux.base);
    const headers = {'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document', Accept: 'text/html', ...extra};
    if (sameSite && this.jar.size) headers.Cookie = this.cookie();
    const r = await raw('GET', full, {headers});
    return sameSite ? this.take(r) : r;
  }
  /** Follow redirects like a browser, recording every hop. */
  async open(url, max = 10) {
    const hops = [];
    let r = await this.nav(url);
    hops.push({url, status: r.status});
    for (let i = 0; i < max && [302, 303].includes(r.status); i++) {
      const loc = r.headers.location;
      const next = loc.startsWith('http') ? loc : amux.base + loc;
      r = await this.nav(next);
      hops.push({url: next, status: r.status});
    }
    return {final: r, hops};
  }
}
const cookieOf = r => (r.headers['set-cookie'] || []).map(c => c.split(';')[0]).find(c => c.startsWith('amux_member='));
const formPost = (p, form) => raw('POST', amux.base + p, {headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: new URLSearchParams(form).toString()});
const invite = async email => {
  const inv = await amux.req('POST', '/api/org/invites', {email, scope_level: 'global', grant_host_access: true}, 10000, OWNER());
  const tok = inv.body.token || String(inv.body.url || '').split('/invite/')[1];
  return cookieOf(await formPost(`/invite/${tok}`, {email, name: email.split('@')[0]}));
};
const available = async (headers = {}) => (await raw('GET', amux.base + '/sso/available', {headers})).body;
const counters = async () => (await amux.req('GET', '/api/contract/counters', undefined, 10000, OWNER())).body;
const isShell = r => r.status === 200 && r.text.includes('AMUX-BOOTSTRAP');
/** waitForURL that says where the page was when it gave up. */
const until = async (page, pred, timeout) => {
  try { await page.waitForURL(pred, {timeout, waitUntil: 'domcontentloaded'}); }
  catch (e) { throw Error(`page stayed at ${page.url()}: ${(await page.content().catch(() => '')).slice(0, 200)}\n${(page.trail || []).join('\n')}\ncookies: ${JSON.stringify((await page.context().cookies()).map(c => [c.name, c.domain, c.secure, c.sameSite]))}`); }
};
const SSO_ENV = {AMUX_OIDC_ISSUER: ISSUER, AMUX_OIDC_CLIENT_ID: CLIENT_ID, AMUX_OIDC_CLIENT_SECRET: CLIENT_SECRET};
const ANN = 'ann@e2e.invalid';

let ok = false;
let browser = null;
try {
  // a. Without SSO nothing changes.
  {
    const b = new Browser();
    const r = await b.nav('/');
    check('a. without SSO a signed-out page load gets the dashboard as before', isShell(r), {status: r.status});
    check('a. and /sso/available says only that SSO is off', JSON.stringify(await available()) === '{"configured":false}', await available());
  }

  await amux.down(); Object.assign(amux.env, SSO_ENV, {AMUX_OIDC_REDIRECT_URL: `${amux.base}/sso/callback`}); await amux.up();
  const annInvite = await invite(ANN);
  check('a. a member accepts an invite (the member SSO signs in)', !!annInvite, annInvite);

  // b. /sso/available.
  {
    const v = await available();
    check('b. a signed-out browser is told to sign in on its own', v.configured && v.auto === true && v.signed_in === false, v);
    check('b. and learns nothing about the provider but its label', !JSON.stringify(v).includes('127.0.0.1') && !JSON.stringify(v).includes(CLIENT_ID), v);
    const o = await available(OWNER());
    check('b. the owner bearer is signed in and stays', o.signed_in === true && o.auto === false, o);
    const m = await available({Cookie: annInvite});
    check('b. a live member session stays', m.signed_in === true && m.auto === false, m);
  }

  // c. Which loads are sent.
  {
    const b = new Browser();
    const r = await b.nav('/board?x=1');
    check('c. a signed-out page load goes to /sso/login?auto=1 and keeps the deep link',
      r.status === 303 && r.headers.location === '/sso/login?auto=1&next=%2Fboard%3Fx%3D1', {status: r.status, location: r.headers.location});
    check('c. with no dashboard in the response', !r.text.includes('AMUX-BOOTSTRAP') && !r.text.includes('_AMUX_AUTH_TOKEN'), r.text.slice(0, 200));
    const sw = await raw('GET', amux.base + '/', {headers: {'Sec-Fetch-Mode': 'same-origin', 'Sec-Fetch-Dest': 'empty', Accept: 'text/html'}});
    check("c. the service worker's fetch of / still gets the shell", isShell(sw), {status: sw.status});
    const bare = await raw('GET', amux.base + '/');
    check('c. so does a request with no fetch metadata', isShell(bare), {status: bare.status});
    const owner = await b.nav('/', OWNER());
    check("c. the owner's bearer is never sent to SSO", isShell(owner), {status: owner.status});
    const off = await b.nav('/?sso=off');
    check('c. ?sso=off serves the dashboard and its own sign-in', isShell(off), {status: off.status});
  }

  // d. A provider that refuses: the hub's 403 page, no redirect back.
  {
    idp.mode = 'hub403'; idp.user = {email: 'viewer@e2e.invalid'};
    const before = idp.authorizeSeen.length;
    const b = new Browser();
    const first = await b.open('/');
    check('d. the first load goes /, /sso/login?auto=1, then the provider, which refuses',
      first.final.status === 403 && first.final.text.includes(HUB_403) && first.hops.length === 3, first.hops);
    check('d. the trip set the hold', b.jar.get('amux_sso_hold') === 'sent', [...b.jar]);
    const pages = [];
    for (let i = 0; i < 4; i++) pages.push(await b.open('/'));
    check('d. reloading never reaches the provider again (no loop)', idp.authorizeSeen.length === before + 1,
      {trips: idp.authorizeSeen.length - before});
    const last = pages.at(-1);
    check('d. each reload stops at a no-access page on this server', pages.every(p => p.final.status === 403
      && p.final.text.includes('No access to this workspace') && !p.final.headers.location && p.hops.at(-1).url.includes('/sso/login?auto=1')), pages.map(p => p.hops));
    check('d. the page offers the manual button and the owner way in, and no dashboard',
      last.final.text.includes('href="/sso/login?next=%2F"') && last.final.text.includes('href="/?sso=off"') && !last.final.text.includes('AMUX-BOOTSTRAP'), last.final.text);
    const manual = await b.nav('/sso/login?next=%2F');
    check('d. the manual button still goes to the provider', manual.status === 303 && manual.headers.location.startsWith(ISSUER + '/authorize'), manual.headers.location);
  }

  // e. The provider signs a stranger in, the cell refuses.
  {
    idp.mode = 'good'; idp.user = {email: 'stranger@other.invalid'};
    const before = idp.authorizeSeen.length;
    const b = new Browser();
    const first = await b.open('/');
    check('e. a sign-in the cell refuses ends on its page, with a retry', first.final.status === 403
      && first.final.text.includes('not a member') && first.final.text.includes('href="/sso/login"') && !cookieOf(first.final), first.hops);
    const again = await b.open('/');
    check('e. the next load does not leave again', idp.authorizeSeen.length === before + 1 && again.final.status === 403
      && again.final.text.includes('No access to this workspace'), again.hops);
  }

  // f. A member signs in in one trip.
  let annSso;
  {
    idp.mode = 'good'; idp.user = {email: ANN, name: 'Ann'};
    const b = new Browser();
    const r = await b.open('/board?x=1');
    annSso = b.jar.get('amux_member');
    check('f. a member signs in in one trip and lands on the deep link',
      isShell(r.final) && r.hops.at(-1).url === amux.base + '/board?x=1' && !!annSso, r.hops);
    const again = await b.nav('/');
    check('f. with a live session nothing redirects', isShell(again), {status: again.status});
    const v = await available({Cookie: 'amux_member=' + annSso});
    check('f. /sso/available says she is signed in', v.signed_in === true && v.auto === false, v);

    // g. Signing out.
    const out = await raw('DELETE', amux.base + '/api/connection/session', {headers: {Cookie: b.cookie(),
      Origin: amux.base.replace(/\/$/, ''), 'Sec-Fetch-Site': 'same-origin'}});
    b.take(out);
    check('g. signing out sets the hold to out', out.status === 200 && b.jar.get('amux_sso_hold') === 'out' && !b.jar.has('amux_member'), {status: out.status, jar: [...b.jar]});
    const trips = idp.authorizeSeen.length;
    const after = await b.open('/');
    check('g. the next load says "You are signed out" instead of signing her straight back in',
      after.final.status === 200 && after.final.text.includes('You are signed out') && idp.authorizeSeen.length === trips, after.hops);
    const back = await b.open('/sso/login?next=%2F');
    check('g. the button signs her in again', isShell(back.final) && b.jar.has('amux_member'), back.hops);
  }

  // h. An expired session.
  {
    const b = new Browser();
    idp.mode = 'good'; idp.user = {email: ANN, name: 'Ann'};
    await b.open('/');
    const tok = b.jar.get('amux_member');
    db('update org_invites set expires_at=1 where token=?', [tok]);
    b.jar.delete('amux_sso_hold'); // as two minutes later
    const r = await b.nav('/');
    check('h. an expired session is sent to sign in again', r.status === 303 && r.headers.location.startsWith('/sso/login?auto=1'), {status: r.status, loc: r.headers.location});
  }

  // i. In Chromium.
  browser = await chromium.launch();
  {
    idp.mode = 'good'; idp.user = {email: ANN, name: 'Ann'};
    const ctx = await browser.newContext({ignoreHTTPSErrors: true});
    const seen = [];
    await ctx.exposeBinding('amuxSeen', ({frame}, v) => { if (frame === frame.page().mainFrame()) seen.push(v); });
    // Every dashboard document reports, at DOMContentLoaded, whether its body
    // could be seen: the cached workers and cards render from that point.
    await ctx.addInitScript(() => document.addEventListener('DOMContentLoaded', () => {
      if (document.querySelector('#amux-auth-withheld') || document.getElementById('settings-menu') || document.title.includes('amux')) {
        window.amuxSeen({url: location.href, visibility: getComputedStyle(document.body).visibility, dashboard: !!document.getElementById('settings-menu')});
      }
    }));
    const page = await ctx.newPage();
    page.trail = [];
    page.on('request', r => { if (r.isNavigationRequest() || r.url().includes('/sso/') || r.url().includes('/api/sessions')) page.trail.push(`> ${r.method()} ${r.url()} ${r.headers().cookie ? 'cookie' : ''}`); });
    page.on('response', async r => { const u = r.url(); if (u.includes('/sso/callback')) page.trail.push('callback set-cookie: ' + JSON.stringify((await r.headersArray()).filter(h => h.name.toLowerCase() === 'set-cookie').map(h => h.value.replace(/=[^;]+/, '=…')))); if (r.request().isNavigationRequest() || u.includes('/sso/') || u.includes('/api/sessions')) page.trail.push(`< ${r.status()} ${u} ${(r.headers()['set-cookie'] || '').split('\n').map(c => c.split('=')[0]).join(',')}`); });
    await page.goto(amux.base + '/#peek=w1', {waitUntil: 'domcontentloaded'});
    await until(page, u => u.origin === amux.base.replace(/\/$/, '') && !u.pathname.startsWith('/sso'), 30000);
    await page.waitForFunction(() => !document.documentElement.classList.contains('amux-sso-pending'), null, {timeout: 20000});
    check('i. a cold load signs in on its own and the dashboard opens', await page.locator('#settings-menu').count() === 1
      && await page.evaluate(() => getComputedStyle(document.body).visibility) === 'visible', {url: page.url(), seen});
    check('i. the gate remembers that this server has SSO', await page.evaluate(() => localStorage.getItem('amux_sso_gate')) === '1');

    // The session ends while the page is open: the next 401 leaves for the provider.
    const tok = (await ctx.cookies()).find(c => c.name === 'amux_member').value;
    db('update org_invites set expires_at=1 where token=?', [tok]);
    await ctx.clearCookies({name: 'amux_sso_hold'});
    idp.mode = 'hub403';
    const trips = idp.authorizeSeen.length;
    await until(page, u => u.href.startsWith(ISSUER), 60000);
    check('i. a session that ends while the page is open goes to sign in on its own',
      (await page.content()).includes(HUB_403) && idp.authorizeSeen.length === trips + 1, page.url());

    // A browser whose session ended and that still has the dashboard cached.
    seen.length = 0;
    await ctx.clearCookies({name: 'amux_sso_hold'});
    await page.goto(amux.base + '/?from=cache', {waitUntil: 'domcontentloaded'}).catch(() => {});
    await until(page, u => u.href.startsWith(ISSUER) || u.pathname.startsWith('/sso/login'), 30000);
    const dash = seen.filter(s => s.dashboard);
    check('i. a signed-out load never shows the dashboard before it leaves', dash.every(s => s.visibility === 'hidden'), seen);

    // Reload a few times: the refusing provider is not reached again.
    const t2 = idp.authorizeSeen.length;
    for (let i = 0; i < 3; i++) {
      await page.goto(amux.base + '/', {waitUntil: 'domcontentloaded'}).catch(() => {});
      await sleep(1500);
    }
    check('i. reloading stops at the no-access page, no loop',
      idp.authorizeSeen.length === t2 && new URL(page.url()).pathname === '/sso/login' && (await page.content()).includes('No access to this workspace'),
      {url: page.url(), trips: idp.authorizeSeen.length - t2});
    await sleep(3000);
    check('i. and stays there', idp.authorizeSeen.length === t2 && new URL(page.url()).pathname === '/sso/login', page.url());

    // ?sso=off: the dashboard's own sign-in, with the SSO button as the fallback.
    await page.goto(amux.base + '/?sso=off', {waitUntil: 'domcontentloaded'});
    await page.locator('#amux-auth-withheld-sso').waitFor({timeout: 30000, waitUntil: 'domcontentloaded'});
    check('i. ?sso=off shows the dashboard sign-in bar with the manual SSO button',
      idp.authorizeSeen.length === t2 && /Sign in with/.test(await page.locator('#amux-auth-withheld-sso').innerText()), page.url());
    await ctx.close();
  }

  // j. Counters.
  {
    const c = (await counters()).sso;
    check('j. the counters say what ran', c.auto === true && c.counts.auto_started >= 4 && c.counts.auto_held >= 6, c);
  }
  ok = true;
} finally {
  if (browser) await browser.close().catch(() => {});
  server.close();
  await amux.stop();
  console.log(`${checks.filter(c => c.ok).length}/${checks.length} checks passed`);
  if (!ok) { console.log('server log:', amux.serverLog); process.exitCode = 1; }
}
