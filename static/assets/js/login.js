'use strict';

(() => {
  const form = document.getElementById('login-form');
  const passwordStep = document.getElementById('login-step-password');
  const codeStep = document.getElementById('login-step-code');
  const pwInput = document.getElementById('login-password');
  const codeInput = document.getElementById('login-code');
  const toggleBtn = document.getElementById('login-toggle-pw');
  const errorEl = document.getElementById('login-error');
  const submitBtn = document.getElementById('login-submit');
  const backBtn = document.getElementById('login-back');
  let pendingToken = null;
  let busy = false;

  function setError(text) {
    errorEl.textContent = text || '';
  }

  function resetToPassword() {
    pendingToken = null;
    passwordStep.hidden = false;
    codeStep.hidden = true;
    backBtn.hidden = true;
    codeInput.value = '';
    submitBtn.textContent = 'Unlock console';
    pwInput.focus();
  }

  toggleBtn.addEventListener('click', () => {
    const show = pwInput.type === 'password';
    pwInput.type = show ? 'text' : 'password';
    toggleBtn.textContent = show ? 'Hide' : 'Show';
    toggleBtn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });

  backBtn.addEventListener('click', () => {
    setError('');
    resetToPassword();
  });

  pwInput.addEventListener('input', () => setError(''));

  codeInput.addEventListener('input', () => {
    codeInput.value = codeInput.value.replace(/\D/g, '').slice(0, 6);
    setError('');
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy) return;
    setError('');

    let payload;
    if (pendingToken) {
      const code = codeInput.value.trim();
      if (!/^\d{6}$/.test(code)) {
        setError('Enter the 6-digit code from your authenticator app.');
        codeInput.focus();
        return;
      }
      payload = { pending_token: pendingToken, code };
    } else {
      const password = pwInput.value;
      if (!password.trim()) {
        setError('Enter your password.');
        pwInput.focus();
        return;
      }
      payload = { password };
    }

    busy = true;
    submitBtn.disabled = true;
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      let data = {};
      try {
        data = await res.json();
      } catch (err) {
        data = {};
      }
      if (res.ok && data.ok) {
        if (data.totp_required) {
          pendingToken = data.pending_token;
          passwordStep.hidden = true;
          codeStep.hidden = false;
          backBtn.hidden = false;
          submitBtn.textContent = 'Verify & sign in';
          pwInput.value = '';
          codeInput.value = '';
          codeInput.focus();
        } else {
          window.location.replace('/');
          return;
        }
      } else if (data.error === 'login_expired') {
        setError(data.message || 'Sign-in expired. Enter your password again.');
        resetToPassword();
      } else {
        setError(data.message || 'Sign-in failed. Try again.');
      }
    } catch (err) {
      setError('Cannot reach the console. Check your connection and try again.');
    } finally {
      busy = false;
      submitBtn.disabled = false;
    }
  });

  (async () => {
    try {
      const res = await fetch('/api/auth/session', {
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json' }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.authenticated) {
          window.location.replace('/');
          return;
        }
      }
    } catch (err) {
      /* stay on the login page */
    }
    pwInput.focus();
  })();
})();
