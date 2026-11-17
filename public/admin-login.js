const loginBtn = document.getElementById('login-btn');
const errorEl = document.getElementById('login-error');
loginBtn.addEventListener('click', async () => {
  errorEl.hidden = true;
  loginBtn.classList.add('loading');
  loginBtn.disabled = true;
  try {
    await authenticateWithDesk('/admin/auth/challenge', '/admin/auth/login', loginBtn.dataset.relay);
    const next = loginBtn.dataset.next;
    window.location.href = next && next.startsWith('/admin') && !next.startsWith('//') ? next : '/admin';
  } catch (err) {
    errorEl.textContent = err.message || 'Sign-in failed.';
    errorEl.hidden = false;
    loginBtn.classList.remove('loading');
    loginBtn.disabled = false;
  }
});
