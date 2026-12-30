// Runs before the first paint, so the page never flashes the wrong theme. A plain script, not a module, for that reason.
(() => {
  const dark = matchMedia('(prefers-color-scheme: dark)');
  let choice = 'system';
  try { choice = localStorage.getItem('nottonight-theme') || 'system'; } catch { /* private mode */ }
  const apply = () => { document.documentElement.dataset.theme = choice === 'system' ? (dark.matches ? 'dark' : 'light') : choice; };
  dark.addEventListener('change', apply);
  window.theme = {
    get: () => choice,
    set: (c) => { choice = c; try { localStorage.setItem('nottonight-theme', c); } catch { /* private mode */ } apply(); },
  };
  apply();
})();
