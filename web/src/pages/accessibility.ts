import { loadConfig } from '../account/native';

// Adds this site's own support link, when an admin has set one.
void loadConfig().then((c) => {
  if (!c?.support || !/^(https:\/\/|mailto:)/.test(c.support)) return;
  const a = document.createElement('a');
  a.href = c.support;
  a.textContent = 'Contact support';
  document.getElementById('contact')?.append(' ', a, '.');
});
