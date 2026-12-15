import {readFile,stat,mkdtemp,writeFile,rm} from 'node:fs/promises';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {tmpdir} from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as lib from './lib/roadmap.js';
const {esc} = lib;
const pages = JSON.parse(await readFile('pages.json','utf8'));
test('published routes and internal links exist', async () => {
  const routes = ['', 'install/', 'docs/', 'roadmap/', ...pages.map(([slug]) => 'docs/'+slug+'/')];
  assert.equal(new Set(routes).size,routes.length);
  for (const route of routes) {
    const html = await readFile('dist/'+route+'index.html','utf8');
    for (const [,url] of html.matchAll(/(?:href|src)="(\/[^"]*)"/g)) {
      const target = url.split('#')[0];
      assert.ok((await stat('dist'+target+(target.endsWith('/') ? 'index.html' : ''))).isFile(), url);
    }
  }
});
test('public pages have the tagline, roadmap, and escaped tracker text', async () => {
  assert.ok((await readFile('dist/index.html','utf8')).includes('AI Hacking Threats Are Real.  Who Is Watching Your Back?'));
  assert.ok((await readFile('dist/roadmap/index.html','utf8')).includes('id="builds"'));
  assert.equal(esc('<img onerror="x">'), '&lt;img onerror=&quot;x&quot;&gt;');
});

const reply = (status, body, headers = {}) => ({
  ok: status >= 200 && status < 300, status,
  headers: {get: name => headers[name.toLowerCase()] ?? null},
  text: async () => JSON.stringify(body instanceof Error ? {} : body),
  json: async () => { if (body instanceof Error) throw body; return body; }
});
async function withFetch(impl, run) {
  const original = globalThis.fetch;
  globalThis.fetch = async url => impl(String(url));
  try { return await run(); } finally { globalThis.fetch = original; }
}
for (const [name, impl, status] of [
  ['403 with x-ratelimit-remaining 0', () => reply(403, {}, {'x-ratelimit-remaining': '0'}), 'remaining=0'],
  ['403 with retry-after', () => reply(403, {}, {'retry-after': '60'}), 'retry-after=60'],
  ['403 with a rate limit message', () => reply(403, {message: 'API Rate Limit exceeded'}), 'message=rate limit'],
  ['429', () => reply(429, {}), '429'],
  ['503', () => reply(503, {}), '503'],
  ['network error', () => { throw new TypeError('fetch failed'); }, 'network error'],
]) {
  test('roadmap build falls back visibly on ' + name, async () => {
    const warnings = [];
    const html = await withFetch(impl, () => lib.roadmapForBuild(line => warnings.push(line)));
    assert.match(html, /roadmap could not be loaded at build time/);
    assert.match(html, /href="https:\/\/github\.com\/bobmatnyc\/agentdog\/issues"/);
    assert.ok(html.includes('id="builds"'));
    assert.equal(warnings.length, 1);
    assert.ok(warnings[0].includes(status), warnings[0]);
  });
}
test('roadmap build renders issues on 200 and sends the token when set', async () => {
  const seen = [];
  process.env.GITHUB_TOKEN = 'test-token-value';
  try {
    const html = await withFetch((url) => reply(200, url.includes('/issues?') ? [{number: 7, title: 'feat: sample item', state: 'open'}] : []), async () => {
      const original = globalThis.fetch;
      globalThis.fetch = async (url, init) => { seen.push(init.headers.Authorization); return original(url, init); };
      return lib.roadmapForBuild(() => assert.fail('no warning expected'));
    });
    assert.match(html, /sample item/);
    assert.ok(!html.includes('could not be loaded'));
    assert.ok(seen.length && seen.every(h => h === 'Bearer test-token-value'));
    assert.ok(!html.includes('test-token-value'));
  } finally { delete process.env.GITHUB_TOKEN; }
});
test('roadmap build fails on a malformed 200 body and on a 404', async () => {
  await assert.rejects(withFetch(() => reply(200, new SyntaxError('bad json')), () => lib.roadmapForBuild(() => {})), SyntaxError);
  await assert.rejects(withFetch(() => reply(404, {}), () => lib.roadmapForBuild(() => {})), /returned 404/);
});
test('roadmap build fails on a 403 without rate-limit evidence, a 401, and a 3xx', async () => {
  await assert.rejects(withFetch(() => reply(403, {message: 'Resource protected by organization SAML enforcement', token: 'test-token-value'}, {'x-ratelimit-remaining': '4999'}), () => lib.roadmapForBuild(() => assert.fail('no fallback'))),
    error => /returned 403, which is not a rate limit/.test(error.message) && !error.message.includes('test-token-value'));
  await assert.rejects(withFetch(() => reply(401, {}), () => lib.roadmapForBuild(() => assert.fail('no fallback'))), /returned 401/);
  await assert.rejects(withFetch(() => reply(302, {}), () => lib.roadmapForBuild(() => assert.fail('no fallback'))), /returned 302/);
});
test('the real build entry succeeds with a rate-limited 403 and publishes the notice', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'agentdog-403-'));
  const stub = path.join(dir, 'stub.mjs');
  await writeFile(stub, "globalThis.fetch = async () => ({ok:false,status:403,headers:{get:n=>n==='x-ratelimit-remaining'?'0':null},text:async()=>'{}',json:async()=>({})});");
  try {
    const {stderr} = await promisify(execFile)(process.execPath, ['--import', stub, 'build.mjs'], {env: {...process.env, GITHUB_TOKEN: ''}});
    assert.match(stderr, /warning: roadmap not loaded: GitHub issues returned 403 \(rate limited: remaining=0\)/);
    assert.match(await readFile('dist/roadmap/index.html', 'utf8'), /roadmap could not be loaded at build time/);
  } finally { await rm(dir, {recursive: true, force: true}); }
});
