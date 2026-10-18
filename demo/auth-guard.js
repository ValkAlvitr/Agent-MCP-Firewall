(() => {
  'use strict';

  fetch('/api/auth/session', {credentials: 'same-origin', cache: 'no-store'})
    .then((response) => response.json())
    .then((session) => {
      if (!session.authenticated) {
        window.location.replace('./login.html?next=%2Ftraceguard-demo.html');
        return;
      }
      const avatar = document.querySelector('.topbar-avatar');
      if (avatar && session.username) {
        avatar.textContent = session.username.slice(0, 2).toUpperCase();
        avatar.title = `当前用户：${session.username}`;
      }
      document.body.classList.remove('auth-pending');
    })
    .catch(() => window.location.replace('./login.html?next=%2Ftraceguard-demo.html'));

  document.querySelector('#logout').addEventListener('click', async () => {
    const button = document.querySelector('#logout');
    button.disabled = true;
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: '{}',
      });
    } catch {
      window.location.replace('./login.html?logged_out=1');
      return;
    }
    window.location.replace('./login.html?logged_out=1');
  });
})();
