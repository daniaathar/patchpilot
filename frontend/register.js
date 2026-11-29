
'use strict';

const form = document.getElementById('register-form');
const button = document.getElementById('register-btn');
const message = document.getElementById('message');

function notify(text, kind = 'error') {
  message.textContent = '';

  const box = document.createElement('div');

  box.className = 'msg ' + kind;
  box.textContent = text;

  message.appendChild(box);
}

form.addEventListener('submit', async event => {
  event.preventDefault();

  message.textContent = '';

  const username =
    document.getElementById('username').value.trim();

  const password =
    document.getElementById('password').value;

  const confirmation =
    document.getElementById('confirm-password').value;

  if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(username)) {
    return notify(
      'Username must contain 3–30 letters, numbers, dots, underscores or hyphens.'
    );
  }

  if (password.length < 12) {
    return notify(
      'Password must contain at least 12 characters.'
    );
  }

  if (new TextEncoder().encode(password).length > 72) {
    return notify('Password is too long.');
  }

  if (password !== confirmation) {
    return notify('Passwords do not match.');
  }

  button.disabled = true;
  button.textContent = 'Creating account...';

  try {
    const tokenResponse = await fetch('/api/csrf-token', {
      credentials: 'same-origin'
    });

    const tokenData = tokenResponse.ok
      ? await tokenResponse.json()
      : {};

    const headers = {
      'Content-Type': 'application/json'
    };

    if (tokenData.csrfToken) {
      headers['X-CSRF-Token'] = tokenData.csrfToken;
    }

    const response = await fetch('/api/register', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: JSON.stringify({
        username,
        password
      })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.message || 'Unable to create account.'
      );
    }

    form.reset();

    notify(
      'Account created successfully. You can now sign in.',
      'ok'
    );

    setTimeout(() => {
      window.location.href = 'login.html';
    }, 1200);

  } catch (error) {
    notify(
      error.message || 'Unable to create account.'
    );

  } finally {
    button.disabled = false;
    button.textContent = 'Create account';
  }
});
