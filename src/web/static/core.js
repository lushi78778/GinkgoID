// 仅改写本地表单响应的历史记录。刷新回到安全入口，不重放上次 POST。
const entry = document.body.dataset.restart;
if (entry) history.replaceState(null, '', entry);
const alertBox = document.querySelector('[role="alert"]');
if (alertBox) alertBox.focus();
// 离开页面进入 bfcache 时清空一次性敏感凭据与密码输入，防止后退恢复。
window.addEventListener('pagehide', (event) => {
  if (!event.persisted) return;
  for (const el of document.querySelectorAll('[data-sensitive]')) {
    if ('value' in el) el.value = '';
    el.textContent = '';
  }
  for (const el of document.querySelectorAll('input[type="password"], input[autocomplete="one-time-code"], input[name="saved"]')) {
    el.value = '';
  }
});
