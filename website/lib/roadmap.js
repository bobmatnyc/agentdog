export const repo = 'https://github.com/bobmatnyc/agentdog';
const api = 'https://api.github.com/repos/bobmatnyc/agentdog';
export const esc = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));

async function collect(resource) {
  const rows = [];
  for (let page = 1; ; page++) {
    const response = await fetch(api + '/' + resource + '?state=all&per_page=100&page=' + page, {
      headers: {Accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN && {Authorization: 'Bearer ' + process.env.GITHUB_TOKEN})},
      signal: AbortSignal.timeout(15000)
    });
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
