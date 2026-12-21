// 仅改写本地表单响应的历史记录。刷新回到安全入口，不重放上次 POST。
const entry = document.body.dataset.restart;
if (entry) history.replaceState(null, '', entry);
const alertBox = document.querySelector('[role="alert"]');
if (alertBox) alertBox.focus();
// 定位到账号设置锚点时，展开对应的折叠表单。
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
  // 浏览器恢复历史页时，高风险操作需要用户重新勾选确认。
  for (const box of document.querySelectorAll('input[type="checkbox"][name="confirm"]')) box.checked = false;
  for (const el of document.querySelectorAll('input[type="password"], input[autocomplete="one-time-code"], input[name="saved"]')) {
    el.value = '';
  }
});

// 与服务端一致，长度下限按 Unicode 码点、上限按 UTF-8 字节数计算。只提示，不截断输入。
for (const field of document.querySelectorAll('[data-new-password]')) {
  const repeat = field.form.elements.namedItem('repeat');
  const status = field.form.querySelector('[data-password-status]');
  const validate = () => {
    const value = field.value;
    let message = '';
    if (value && [...value].length < 12) message = '新密码至少需要 12 个字符';
    else if (new TextEncoder().encode(value).length > 1024) message = '新密码不能超过 1024 个 UTF-8 字节';
    const mismatch = repeat?.value && repeat.value !== value ? '两次输入的新密码不一致' : '';
    field.setCustomValidity(message);
    if (repeat) repeat.setCustomValidity(mismatch);
    for (const input of [field, repeat]) {
      if (!input) continue;
      if (input.validity.customError) input.setAttribute('aria-invalid', 'true');
      else input.removeAttribute('aria-invalid');
    }
    const text = message || mismatch;
    if (status.textContent !== text) status.textContent = text;
  };
  field.addEventListener('input', validate);
  repeat?.addEventListener('input', validate);
  // 从浏览器历史恢复后按当前表单值重算，避免旧错误阻止再次提交。
  window.addEventListener('pageshow', validate);
}
