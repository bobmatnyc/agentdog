// Keep the build-time snapshot visible when GitHub is unavailable.
fetch('/api/roadmap').then(async response => {
  if (response.ok) document.getElementById('roadmap').innerHTML = await response.text();
}).catch(() => {});
