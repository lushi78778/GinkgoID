// 每份草稿和已接入应用独立校验。只提示本表单的错误，最终结果以服务端为准。
const reservedResponseKeys = new Set(['code', 'state', 'error', 'error_description', 'error_uri', 'iss']);

function validDomain(domain) {
  const labels = domain.split('.');
  return domain.length <= 243 && labels.length >= 2 && !/^\d+$/.test(labels.at(-1)) &&
    labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function linkError(value, domain) {
  if (!value) return ''; // 空值由 required 处理。
  if (value.length > 2048 || /[^\x21-\x7e]|[#*\\]|%(?![0-9a-f]{2})/i.test(value)) {
    return '须使用有效的 ASCII 地址，不能包含空格、片段、通配符或反斜杠';
  }
  // URL 会省略显式的 :443，因此用原文核对主机部分，再解码查询字段。
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  if (!authority || authority.toLowerCase() !== domain) {
    return '须使用同一域名的 HTTPS 地址，不能含账号或端口';
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    return '地址格式无效';
  }
  if (url.search.includes(';')) return '查询参数中的分号须转义';
  for (const key of url.searchParams.keys()) {
    if (reservedResponseKeys.has(key)) return '不能预占 OAuth 响应字段 ' + key;
  }
  return '';
}

for (const [index, hint] of document.querySelectorAll('[data-check]').entries()) {
  const form = hint.closest('form');
  const { domain, offline } = form.elements;
  const links = [['privacy', '隐私链接'], ['redirect', '登录回调'], ['logout', '退出回调']];
  hint.id = 'application-feedback-' + index;
  const validate = () => {
    const host = (domain?.value ?? form.dataset.domain ?? '').toLowerCase();
    const issues = [];
    const check = (field, name, error) => {
      field.setAttribute('aria-describedby', hint.id);
      field.setCustomValidity(error);
      if (error) {
        field.setAttribute('aria-invalid', 'true');
        issues.push(name + error);
      } else {
        field.removeAttribute('aria-invalid');
      }
    };
    const ready = validDomain(host);
    if (domain) check(domain, '域名', host && !ready ? '须由至少两级有效标签组成，不含协议和端口，顶级域不能全为数字' : '');
    for (const [name, label] of links) {
      const field = form.elements[name];
      if (field) check(field, label, ready ? linkError(field.value, host) : '');
    }
    const text = issues.join('。') || (offline?.checked ?
      '离线访问会在登录自然过期后继续有效，请在隐私说明中披露。' : '链接须与所填域名一致，审核后仅允许修改路径。');
    if (hint.textContent !== text) hint.textContent = text;
  };
  form.addEventListener('input', validate);
  validate();
}
