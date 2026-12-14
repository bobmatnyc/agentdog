import {readFile,stat} from 'node:fs/promises';
import test from 'node:test';
import assert from 'node:assert/strict';
import {esc} from './lib/roadmap.js';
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
