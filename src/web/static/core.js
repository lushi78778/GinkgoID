// 仅改写本地表单响应的历史记录。刷新回到安全入口，不重放上次 POST。
const entry = document.body.dataset.restart;
if (entry) history.replaceState(null, '', entry);
const alertBox = document.querySelector('[role="alert"]');
if (alertBox) alertBox.focus();
// 旧的账号书签可以直达 2.0 账号页中的折叠表单。
function openLinkedDetails() {
  const target = document.getElementById(location.hash.slice(1));
  if (target instanceof HTMLDetailsElement) target.open = true;
}
openLinkedDetails();
window.addEventListener('hashchange', openLinkedDetails);
if (navigator.clipboard) {
  for (const button of document.querySelectorAll('[data-copy]')) {
    const source = document.getElementById(button.dataset.copy);
    const status = button.closest('[data-copy-group]')?.querySelector('[role="status"]');
    if (!source || !status) continue;
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        status.textContent = '已复制';
      } catch {
        status.textContent = '复制未成功，请手动选择文本';
      }
    });
  }
}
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
