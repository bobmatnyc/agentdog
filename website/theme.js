(() => {
  const key = 'agentdog-theme';
  function apply(choice) {
    const root = document.documentElement;
    if (choice === 'light' || choice === 'dark') root.dataset.theme = choice;
    else delete root.dataset.theme;
  }
  try { apply(localStorage.getItem(key)); } catch {}
  document.addEventListener('DOMContentLoaded', () => {
    const select = document.querySelector('#theme');
    select.value = document.documentElement.dataset.theme || 'system';
    select.parentElement.hidden = false;
    select.addEventListener('change', () => {
      apply(select.value);
      try { localStorage.setItem(key, select.value); } catch {}
    });
    window.addEventListener('storage', event => {
      if (event.key !== key && event.key !== null) return;
      apply(event.newValue);
      select.value = document.documentElement.dataset.theme || 'system';
    });
  });
})();
