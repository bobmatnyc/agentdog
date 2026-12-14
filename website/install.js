// Browser-only walkthrough. State lasts for this page visit.
const scenario = document.querySelector('#scenario');
const wizard = document.querySelector('#wizard');
const clients = {cc: 'Claude Code', cx: 'Codex'};
const available = () => scenario.value === 'both' ? Object.keys(clients) :
  Object.keys(clients).filter(id => id === scenario.value);
let selected;
let setupUsed;
let monitoring;
let saved;

function reset() {
  selected = available()[0];
  wizard.oninput = null;
  saved = false;
  setupUsed = false;
  monitoring = false;
  discover();
}
function endpoints() {
  return available().map(id => `<option value="${id}" ${selected === id ? 'selected' : ''}>${clients[id]}</option>`).join('');
}
function button(action, label) {
  return `<button type="button" data-action="${action}">${label}</button>`;
}
function discover() {
  wizard.innerHTML = `<h3>Local discovery</h3><p>${selected ?
    'Configuration found for ' + available().map(id => clients[id]).join(' and ') + '. Sign-in and endpoint access are unverified.' :
    'No supported client configuration found. Local monitoring is available.'}</p>
    <p>Model use so far · 0 calls · 0 tokens</p>
    ${selected ? '<label>Configuration assistant <select id="client">' + endpoints() + '</select></label>' + button('review','Review optional assistance') : ''}
    ${button('local','Continue with local monitoring')}`;
}
function review(recurring) {
  const purpose = recurring ? 'monitoring' : 'setup';
  const payload = recurring ? '{"rule":"credential-request","source":"tool result","severity":"review"}' :
    JSON.stringify({client:clients[selected], rules:['credential-request','instruction-override'], mode:'observe'});
  wizard.innerHTML = `<h3>Review ${purpose} access · ${clients[selected]}</h3>
    <p>${recurring ? 'Send a redacted finding only when a local rule matches. This grant can be revoked.' : 'Request configuration suggestions once. Review the suggestions before saving.'}</p>
    <details open><summary>Sample data the endpoint would receive</summary><pre><code>${payload}</code></pre></details>
    <p>${recurring ? 'Example budget: up to 2 calls per day, 800 input and 200 output tokens per call. Over 30 days: up to 48,000 input and 12,000 output tokens.' :
      'Example setup budget: 1 call, up to 1,200 input and 300 output tokens including instructions and reply.'}</p>
    <p>Illustrative caps. Dollar cost depends on your model and plan.</p>
    <details><summary>Estimate cost with your rates</summary>
    <label>USD per million input tokens <input type="number" min="0" step="any" id="rate-in"></label>
    <label>USD per million output tokens <input type="number" min="0" step="any" id="rate-out"></label>
    <output id="cost">Enter both rates to estimate the budget.</output></details>
    ${button(recurring ? 'allow-monitor' : 'allow-setup',recurring ? 'Allow monitoring within budget' : 'Allow one setup request')}
    ${button('local','Decline and continue locally') + button('unavailable','Try an unavailable endpoint')}`;
  wizard.oninput = () => {
    const rates = ['#rate-in','#rate-out'].map(id => wizard.querySelector(id).valueAsNumber);
    wizard.querySelector('#cost').textContent = rates.every(v => Number.isFinite(v) && v >= 0)
      ? 'Estimated maximum · USD ' + ((rates[0]*(recurring ? 48000 : 1200) + rates[1]*(recurring ? 12000 : 300))/1e6).toFixed(4) + (recurring ? ' per 30 days' : ' for setup')
      : 'Enter both rates to estimate the budget.';
  };
}
function status(unavailable = false) {
  wizard.innerHTML = `<h3>Monitoring · ${monitoring ? 'local rules + ' + clients[selected] : 'local rules only'}</h3>
    ${unavailable ? '<p>The endpoint was unavailable. Local defaults are active.</p>' : ''}
    ${saved ? '<p>Authenticated settings saved in this simulation.</p>' : ''}
    <p>On-device text normalization, phrase matching and regular expressions look for instruction overrides and credential requests. Matches appear as findings for review.</p>
    <p>${monitoring ? 'Assisted reviews stop at the budget limit. Local rules keep running.' : 'Ongoing model usage · 0 calls · 0 tokens · $0'}</p>
    ${setupUsed ? '<p>The one-time setup grant has expired.</p>' : ''}
    ${monitoring ? button('local','Revoke monitoring access') : selected ? button('monitor','Review optional monitoring assistance') : ''}
    ${button('restart','Restart walkthrough')}`;
}
wizard.addEventListener('click', event => {
  const action = event.target.closest('button')?.dataset.action;
  if (!action) return;
  wizard.oninput = null;
  if (action === 'review') {
    selected = wizard.querySelector('#client').value;
    review(false);
  } else if (action === 'allow-setup') {
    setupUsed = true;
    wizard.innerHTML = '<h3>Review suggested settings</h3><p>Enable credential-request and instruction-override rules in observe mode. The native app requires Touch ID or your OS password before saving. This preview never asks for a password.</p>' +
      button('apply','Simulate authentication and apply') + button('local','Keep local defaults');
  } else if (action === 'monitor') review(true);
  else if (action === 'restart') reset();
  else {
    monitoring = action === 'allow-monitor';
    if (action === 'apply') saved = true;
    status(action === 'unavailable');
  }
});
scenario.addEventListener('change', reset);
reset();
