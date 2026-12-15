import {cp, mkdir, readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';
import MarkdownIt from 'markdown-it';
import GithubSlugger from 'github-slugger';
import {esc, repo, roadmapForBuild} from './lib/roadmap.js';

const pages = JSON.parse(await readFile('pages.json', 'utf8'));
const output = 'dist';
const theme = await readFile('theme.js', 'utf8');
const repository = path.resolve('..');
const byFile = new Map(pages.map(([slug,, file]) => [file, '/docs/' + slug + '/']));
const tagline = 'AI Hacking Threats Are Real.  Who Is Watching Your Back?';
const nav = '<a href="/docs/">Docs</a><a href="/roadmap/">Roadmap</a><a href="/roadmap/#builds">Builds</a>';
async function page(route, title, body) {
  const dir = path.join(output, route);
  await mkdir(dir, {recursive:true});
  await writeFile(path.join(dir, 'index.html'), `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Investigate prompt injection, exposed API keys, and unexpected AI provider usage on macOS and Linux."><title>${esc(title)} · Agentdog</title><meta name="color-scheme" content="light dark"><script>${theme}</script><link rel="icon" type="image/png" href="/assets/ad-icon.png"><link rel="stylesheet" href="/style.css"></head><body><header><a href="/" aria-label="Agentdog home"><img src="/assets/ad-icon.png" width="44" height="44" alt=""> AgentDog</a><nav>${nav}<label class="appearance" hidden><select id="theme" aria-label="Appearance"><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label></nav></header><main>${body}</main><footer><a class="footer-brand" href="/"><img src="/assets/ad-icon.png" width="24" height="24" alt="">AgentDog</a><a href="/assets/agentdog-brand-kit.zip" download>Brand kit ↓</a><a href="${repo}">GitHub ↗</a></footer></body></html>`);
}
function render(source, file) {
  const md = new MarkdownIt({html:false, linkify:false});
  const ids = new GithubSlugger();
  md.renderer.rules.heading_open = (tokens,i,opts,env,self) => {
    tokens[i].attrSet('id', ids.slug(tokens[i+1].content));
    return self.renderToken(tokens,i,opts);
  };
  md.renderer.rules.link_open = (tokens,i,opts,env,self) => {
    const url = tokens[i].attrGet('href');
    if (url && !/^(?:[a-z]+:|#|\/)/i.test(url)) {
      const [name, hash] = url.split('#');
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(file), name));
      tokens[i].attrSet('href', (byFile.get(target) ?? repo + '/blob/main/' + target) + (hash ? '#' + hash : ''));
    }
    return self.renderToken(tokens,i,opts);
  };
  return md.render(source.replace(/^<!-- incident -->$/m, ''));
}
const docIndex = pages.map(([slug,title]) => '<li><a href="/docs/' + slug + '/">' + esc(title) + '</a></li>').join('');
await page('', 'Personal laptop monitor', `
<section class="hero grid">
  <div class="intro">
    <p class="kicker">PERSONAL LAPTOP MONITOR · macOS / Linux</p>
    <h1>${tagline}</h1>
    <p>Investigate prompt injection, exposed API keys, and unfamiliar agent tools on your laptop. Start with local evidence. Connect a provider when you want to check usage.</p>
    <a class="button" href="/install/">Get started →</a><a class="secondary" href="/docs/ai-threats/">Explore AI threats ↗</a>
  </div>
  <figure class="mascot"><img src="/assets/agentdog-hero.webp" alt="AgentDog, a friendly shepherd wearing a teal cape with an AD shield clasp." fetchpriority="high"></figure>
</section>
<section class="group field-guide"><h2>Investigate an AI threat</h2><div class="cards">
  <div><h3>Prompt injection</h3><p>Did a tool result ask for a secret? Compare what the agent read with what it actually did.</p><a href="/docs/ai-threats/">Read the threat guide →</a></div>
  <div><h3>Key theft</h3><p>Unexpected API usage can continue after your laptop sleeps. Check the provider’s figures alongside local evidence.</p><a href="/docs/ai-threats/#check-for-unexpected-key-usage">Check key usage →</a></div>
  <div><h3>Changed skills</h3><p>Find new or modified skill manifests by comparing installed agent tools with a saved baseline.</p><a href="/docs/inventory/">Inspect installed tools →</a></div>
</div></section>
<section class="local"><div><h2>Start on your laptop</h2><p>Health, inventory, and incident evidence work locally, even without a cloud account.</p></div><pre><code>agentdog health --text
agentdog inventory</code></pre></section>`);
await page('install', 'Installation and first-run setup', await readFile('install.html', 'utf8'));
await page('docs','Documentation', '<p class="kicker">DOCUMENTATION</p><h1>Operator guide</h1><p>Agentdog is a standalone personal laptop monitor for macOS and Linux. Health checks, skill inventory, and incident evidence work locally without cloud credentials or cloud CLIs. <a href="/install/">Install the macOS preview</a> or build the CLI, then run a health check.</p><pre><code>cargo build --release --locked\n./target/release/agentdog health --text</code></pre><p><a href="' + repo + '#build-from-source">Build prerequisites ↗</a></p><ul class="directory">' + docIndex + '</ul>');
for (const [slug,title,file] of pages) {
  if (!/^[a-z0-9-]+$/.test(slug) || !file.startsWith('docs/') || file.includes('..') || !file.endsWith('.md')) throw new Error('Invalid public page: ' + file);
  const source = await readFile(path.join(repository,file),'utf8');
  await page('docs/'+slug, title, '<article><a href="/docs/">← Documentation</a>' + (slug === 'prompt' ? '<h1>' + esc(title) + '</h1>' : '') + render(source,file) + '<p><a href="' + repo + '/blob/main/' + file + '">View source ↗</a></p></article>');
}
await page('roadmap','Roadmap and builds','<p class="kicker">ROADMAP</p><h1>Roadmap &amp; builds</h1><p>Explore upcoming capabilities and find macOS and Linux preview downloads.</p><div id="roadmap">' + await roadmapForBuild() + '</div><script src="/roadmap-refresh.js" defer></script>');
await Promise.all(['style.css','roadmap-refresh.js','install.js'].map(file => cp(file,path.join(output,file))));

await cp('assets', path.join(output, 'assets'), {recursive:true});
