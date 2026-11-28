/* Cyber Resilience Authority sign-in page: the single owner account (backend/auth.py).
 * Texts are written in English; i18n.js translates them in the chosen language. */
(() => {
  const $ = selector => document.querySelector(selector);
  let creating = false;

  function useLanguage(lang) {
    const current = window.CSI18N.setLang(lang);
    document.querySelectorAll('.lang-btn').forEach(btn => btn.classList.toggle('active', btn.dataset.lang === current));
    try { localStorage.setItem('cs-lang', current); } catch (_) { /* storage unavailable */ }
  }

  async function call(path, payload) {
    const options = payload ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) } : {};
    const response = await fetch(`/api/auth/${path}`, options);
    let body = null;
    try { body = await response.json(); } catch (_) { /* non-JSON */ }
    return { ok: response.ok, body };
  }

  function showError(message) {
    const box = $('#login-error');
    box.textContent = message;
    box.hidden = !message;
  }

  function createMode() {
    creating = true;
    $('#login-title').textContent = 'Create the owner account';
    $('#login-lead').textContent = 'Only one account can ever be created. Choose a password of at least 10 characters and keep it safe.';
    $('#login-submit').textContent = 'Create account';
    $('#login-pass').autocomplete = 'new-password';
    $('#login-repeat').hidden = false;
  }

  async function submit(event) {
    event.preventDefault();
    const username = $('#login-user').value.trim(), password = $('#login-pass').value;
    if (!username || !password) return showError('Enter your login and password.');
    if (creating && username.length < 3) return showError('Choose a login of at least 3 characters.');
    if (creating && password.length < 10) return showError('Choose a password of at least 10 characters.');
    if (creating && password !== $('#login-pass2').value) return showError('The two passwords do not match.');
    showError('');
    const button = $('#login-submit');
    button.disabled = true;
    try {
      const { ok, body } = await call(creating ? 'register' : 'login', { username, password });
      if (ok) { location.reload(); return undefined; }  // the server now serves the workspace
      const detail = body && body.detail;
      showError(typeof detail === 'string' ? detail : 'Enter your login and password.');
    } catch (_) {
      showError('Cannot reach the Cyber Resilience Authority backend. Is it running?');
    }
    button.disabled = false;
    return undefined;
  }

  document.addEventListener('DOMContentLoaded', async () => {
    let lang = 'en';
    try { lang = localStorage.getItem('cs-lang') || 'en'; } catch (_) { /* ignore */ }
    useLanguage(lang);
    document.querySelectorAll('.lang-btn').forEach(btn => btn.addEventListener('click', () => useLanguage(btn.dataset.lang)));
    $('#login-form').addEventListener('submit', submit);
    try {
      const { body } = await call('status');
      if (body.authenticated) { location.reload(); return; }
      if (!body.registered && !body.can_register) { $('#login-wait').hidden = false; return; }
      if (!body.registered) createMode();
    } catch (_) {
      showError('Cannot reach the Cyber Resilience Authority backend. Is it running?');
    }
    $('#login-form').hidden = false;
    $('#login-user').focus();
  });
})();
