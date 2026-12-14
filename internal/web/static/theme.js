// Restore a manually chosen theme before first paint (login page and panel);
// the toggle itself lives in app.js.
try {
  const t = localStorage.getItem('theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch {}
