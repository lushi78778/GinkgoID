// 客户端仅提示填写错误。审批前服务端会再次校验所有链接及权限。
for (const hint of document.querySelectorAll('[data-check]')) {
  const form = hint.closest('form');
  const validate = () => {
    const domain = (form.elements.domain?.value ?? form.dataset.domain).toLowerCase();
    const issues = [];
    const input = form.elements.domain;
    if (input) {
      const valid = domain.includes('.') && !/^\d+(\.\d+)+$/.test(domain) &&
        domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
      input.setCustomValidity(valid ? '' : '请填写不含协议和端口的完整域名');
      if (!valid) issues.push('域名格式错误');
    }
    for (const [name,label] of [['privacy','隐私链接'],['redirect','登录回调'],['logout','退出回调']]) {
      const field = form.elements[name];
      if (!field) continue;
      const value = field.value;
      const ok = !value || (domain && value.toLowerCase().split(/[/?#]/)[2] === domain &&
        /^https:\/\//i.test(value) && !/[\s#*\\]/.test(value));
      field.setCustomValidity(ok ? '' : '须使用 HTTPS 且主机与所填域名一致');
      if (!ok) issues.push(label + '须使用同一域名的 HTTPS 地址');
    }
    hint.textContent = issues.join('。') || (form.elements.offline?.checked ?
      '离线访问会在登录自然过期后继续有效，请在隐私说明中披露。' : '链接须与所填域名一致，审核后仅允许修改路径。');
  };
  form.addEventListener('input',validate);
}
