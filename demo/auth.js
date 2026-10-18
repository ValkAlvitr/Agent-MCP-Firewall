(() => {
  'use strict';

  const form = document.querySelector('#auth-form');
  const message = document.querySelector('#auth-message');
  const submit = form.querySelector('[type="submit"]');
  const safeDestination = () => {
    const requested = new URLSearchParams(window.location.search).get('next');
    return requested === '/traceguard-demo.html' ? requested : '/traceguard-demo.html';
  };

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    message.textContent = '';
    const formData = new FormData(form);
    const username = String(formData.get('username') || '').trim();
    const password = String(formData.get('password') || '');
    if (form.dataset.authMode === 'register' && password !== String(formData.get('password-confirm') || '')) {
      message.textContent = '两次输入的密码不一致。';
      return;
    }
    if (form.dataset.authMode === 'register' && password.length < 12) {
      message.textContent = '密码至少需要 12 个字符。';
      return;
    }

    submit.disabled = true;
    submit.dataset.label = submit.textContent;
    submit.textContent = '正在验证…';
    try {
      const endpoint = form.dataset.authMode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({username, password}),
      });
      const result = await response.json().catch(() => null);
      if (!result) throw new Error('当前服务未启用账户认证，请运行 bash demo/run_authenticated_demo.sh。');
      if (!response.ok) throw new Error(result.message || '认证失败，请稍后重试。');
      window.location.replace(safeDestination());
    } catch (error) {
      message.textContent = error instanceof TypeError
        ? '无法连接本地认证服务，请运行 bash demo/run_authenticated_demo.sh。'
        : error.message;
      submit.disabled = false;
      submit.textContent = submit.dataset.label;
    }
  });
})();
