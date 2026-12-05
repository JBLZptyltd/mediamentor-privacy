// The password-reset page's logic (reset-password.html), written 2026-12-06.
//
// How a reset works:
//   1. The app asks Supabase to send a reset email and names this page as
//      where the link should land (`redirectTo`, LegalLinks.passwordReset).
//   2. The athlete taps the link. Supabase checks it and sends the browser
//      here with a one-hour sign-in in the address after the '#':
//      `#access_token=…&refresh_token=…&type=recovery`. (The part after '#'
//      never leaves the phone: browsers do not send it to any server.)
//   3. The athlete types a new password; this page sends it to Supabase with
//      that sign-in (PUT /auth/v1/user), and tells them to log in in the app.
//
// The app must ask for the email WITHOUT the "PKCE" handshake, or the link
// arrives here as `?code=…`, which only the app could exchange. See
// SupabaseAuthRepository.sendPasswordReset.
//
// Pure functions are exported for tests (scripts/test/reset_page.test.mjs);
// the browser wiring at the bottom only runs in a page.

'use strict';

const SUPABASE_URL = 'https://ypwtawjrcnacstrlsumx.supabase.co';
// The publishable key: public by design, it ships inside the app.
const PUBLISHABLE_KEY = 'sb_publishable_tYER4bfPIkkUPXg8s0ZVXA_u4pdkbE7';

// Same rule as the app (lib/src/features/auth/domain/auth_validators.dart)
// and the Supabase project setting: 8+ characters, a letter and a number.
const MIN_LENGTH = 8;

/** What the link brought: a recovery sign-in, an error, or nothing usable. */
function readLink(hash, search) {
  const h = new URLSearchParams(String(hash || '').replace(/^#/, ''));
  const q = new URLSearchParams(String(search || '').replace(/^\?/, ''));
  const errorCode = h.get('error_code') || q.get('error_code') || h.get('error') || q.get('error');
  if (errorCode) {
    return { kind: 'error', code: errorCode };
  }
  const token = h.get('access_token');
  if (token && h.get('type') === 'recovery') {
    return { kind: 'recovery', token };
  }
  if (q.get('code')) {
    // A PKCE link: only the app that asked could finish it. Means the app is
    // an old build or the request was made the wrong way.
    return { kind: 'error', code: 'pkce_code' };
  }
  return { kind: 'none' };
}

/** The sentence under the field, or null when the password is acceptable. */
function checkPassword(password, confirm) {
  const p = String(password || '');
  if (p.length === 0) return 'Type a new password.';
  if (p.length < MIN_LENGTH) return `Use at least ${MIN_LENGTH} characters.`;
  if (!/[A-Za-z]/.test(p) || !/[0-9]/.test(p)) return 'Mix in at least one letter and one number.';
  if (p !== String(confirm || '')) return "Those two don't match.";
  return null;
}

/** Plain words for what Supabase said back. */
function messageFor(status, body) {
  const code = (body && (body.error_code || body.code)) || '';
  if (status >= 200 && status < 300) return null;
  if (code === 'same_password') return "That's your current password. Pick a new one.";
  if (code === 'weak_password') {
    const reasons = (body && body.weak_password && body.weak_password.reasons) || [];
    if (reasons.includes('pwned')) {
      return "That password has turned up in a data leak elsewhere, so it isn't safe. Pick a different one.";
    }
    return 'Too easy to guess. Use at least 8 characters with a letter and a number.';
  }
  if (status === 401 || status === 403 || code === 'session_expired' || code === 'bad_jwt') {
    return 'This link has run out. In the app, tap Forgot password? and send a new one.';
  }
  if (status === 429) return 'Too many tries. Wait a few minutes and try again.';
  return "That didn't go through. Check your connection and try again.";
}

/** What to show when the link itself is unusable. */
function linkProblem(code) {
  if (code === 'pkce_code') {
    return 'This link was made for an older version of the app. In the app, tap Forgot password? and send a new one.';
  }
  return 'This link has expired or has already been used. In the app, tap Forgot password? and send a new one.';
}

async function setPassword(token, password, fetchImpl) {
  const res = await fetchImpl(`${SUPABASE_URL}/auth/v1/user`, {
    method: 'PUT',
    headers: {
      apikey: PUBLISHABLE_KEY,
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ password }),
  });
  const body = await res.json().catch(() => ({}));
  return { status: res.status, body };
}

if (typeof module !== 'undefined') {
  module.exports = { readLink, checkPassword, messageFor, linkProblem, setPassword, SUPABASE_URL, MIN_LENGTH };
}

if (typeof document !== 'undefined') {
  const link = readLink(window.location.hash, window.location.search);
  // Take the sign-in out of the address bar and history straight away, so a
  // screenshot or a shared tab can't carry it.
  if (window.location.hash || window.location.search) {
    history.replaceState(null, '', window.location.pathname);
  }

  const show = (id) => {
    for (const s of document.querySelectorAll('[data-state]')) s.hidden = s.id !== id;
  };

  if (link.kind === 'recovery') {
    show('form-state');
    const form = document.getElementById('form');
    const pw = document.getElementById('password');
    const confirm = document.getElementById('confirm');
    const error = document.getElementById('error');
    const button = document.getElementById('submit');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const problem = checkPassword(pw.value, confirm.value);
      error.textContent = problem || '';
      if (problem) return;
      button.disabled = true;
      button.textContent = 'Saving…';
      let message;
      try {
        const { status, body } = await setPassword(link.token, pw.value, window.fetch.bind(window));
        message = messageFor(status, body);
      } catch (_) {
        message = messageFor(0, {});
      }
      if (message === null) {
        show('done-state');
        return;
      }
      error.textContent = message;
      button.disabled = false;
      button.textContent = 'Save new password';
    });
  } else if (link.kind === 'error') {
    document.getElementById('problem-text').textContent = linkProblem(link.code);
    show('problem-state');
  } else {
    document.getElementById('problem-text').textContent =
      'To reset your password, open the app, tap Forgot password? on the log-in screen, and use the link in the email.';
    show('problem-state');
  }
}
