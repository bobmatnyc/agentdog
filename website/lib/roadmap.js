export const repo = 'https://github.com/bobmatnyc/agentdog';
const api = 'https://api.github.com/repos/bobmatnyc/agentdog';
export const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));

// Thrown when GitHub cannot answer right now (rate limit, outage, network); any other failure is a bug and stays fatal.
export class GithubUnavailable extends Error {}

// A 403 is a rate limit only with evidence; a token without access also gets 403 and must fail the build.
async function rateLimitEvidence(response) {
  const found = [];
  const remaining = response.headers?.get('x-ratelimit-remaining');
  if (remaining === '0') found.push('remaining=0');
  const retry = response.headers?.get('retry-after');
  if (retry) found.push('retry-after=' + retry);
  try {
    if (/rate limit/i.test(await response.text())) found.push('message=rate limit');
  } catch {}
  return found.join(', ');
}

async function collect(resource) {
  const rows = [];
  for (let page = 1; ; page++) {
    let response;
    try {
      response = await fetch(api + '/' + resource + '?state=all&per_page=100&page=' + page, {
        headers: {Accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN && {Authorization: 'Bearer ' + process.env.GITHUB_TOKEN})},
        signal: AbortSignal.timeout(15000)
      });
    } catch (error) {
      throw new GithubUnavailable('GitHub ' + resource + ' network error: ' + (error?.name || 'Error'));
    }
    if (response.status === 429 || response.status >= 500) throw new GithubUnavailable('GitHub ' + resource + ' returned ' + response.status);
    if (response.status === 403) {
      const evidence = await rateLimitEvidence(response);
      if (!evidence) throw new Error('GitHub ' + resource + ' returned 403, which is not a rate limit (check token access, e.g. SSO authorisation)');
      throw new GithubUnavailable('GitHub ' + resource + ' returned 403 (rate limited: ' + evidence + ')');
    }
    if (!response.ok) throw new Error('GitHub ' + resource + ' returned ' + response.status);
    const batch = await response.json();
    rows.push(...batch);
    if (batch.length < 100) return rows;
  }
}

export async function roadmap() {
  const [all, milestones, releases] = await Promise.all(['issues','milestones','releases'].map(collect));
  const issues = all.filter(i => !i.pull_request);
  function group(title, members, milestone) {
    const closed = members.filter(i => i.state === 'closed').length;
    return '<section class="group"><h2>' + (milestone ? '<a href="' + repo + '/milestone/' + milestone.number + '">' + esc(title) + '</a>' : esc(title)) + '</h2>' +
      (milestone ? '<p>' + esc(milestone.state) + ' · ' + closed + ' of ' + members.length + ' issues closed</p>' : '') +
      '<ul>' + members.map(i => '<li><a href="' + repo + '/issues/' + i.number + '"><small>#' + i.number + '</small> ' + esc(i.title.replace(/^(feat|docs|research|fix):\s*/i, '').replace(/\s*\(phase [a-d](?:, after #\d+)?\)$/i, '')) + '</a><small>' + esc(i.state) + '</small></li>').join('') + '</ul></section>';
  }
  const downloads = releases.filter(r => !r.draft && (/^v\d+\.\d+\.\d+$/.test(r.tag_name) || r.tag_name.startsWith('milestone-')));
  return milestones.sort((a,b) => a.number-b.number).map(m => group(m.title, issues.filter(i => i.milestone?.number === m.number), m)).join('') +
    group('Issues without a milestone', issues.filter(i => !i.milestone)) +
    '<section id="builds" class="group"><h2>Release builds</h2>' +
    (downloads.length ?
      '<ul>' + downloads.map(r => '<li><a href="' + repo + '/releases/tag/' + encodeURIComponent(r.tag_name) + '">' + esc(r.name || r.tag_name) + '</a></li>').join('') + '</ul>' :
      '<p>Preview downloads for macOS and Linux will appear here when available.</p>') + '</section>';
}

export const roadmapFallback = '<section class="group" id="roadmap-unavailable"><h2>Roadmap unavailable</h2><p>The roadmap could not be loaded at build time; see <a href="' + repo + '/issues">GitHub issues</a>.</p></section><section id="builds" class="group"><h2>Release builds</h2><p>See <a href="' + repo + '/releases">GitHub releases</a>.</p></section>';

// Build-time wrapper: a rate limit or outage renders an explicit notice; every other error still fails the build.
export async function roadmapForBuild(warn = console.warn) {
  try {
    return await roadmap();
  } catch (error) {
    if (!(error instanceof GithubUnavailable)) throw error;
    warn('warning: roadmap not loaded: ' + error.message);
    return roadmapFallback;
  }
}
