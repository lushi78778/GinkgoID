// 只在本页提供填写提示。输入过程中不上传申请资料，准入策略和 DNS 核验由服务端执行。
(function () {
  "use strict";
  const form = document.querySelector("form[data-application]");
  if (!form) return;
  const domain = form.elements.namedItem("domain");
  const callbacks = form.elements.namedItem("redirect_uris");
  const reserved = new Set(["code", "state", "error", "error_description", "error_uri", "iss"]);
  const encoder = new TextEncoder();
  const feedback = new Map();

  function httpsURL(raw) {
    if (!/^https:\/\//i.test(raw) || /[\\\s]/.test(raw)) return null;
    try {
      const url = new URL(raw);
      return url.username || url.password ? null : url;
    } catch {
      return null;
    }
  }

  function problem(field) {
    const value = field.value.trim();
    if (!value) return "请填写此项。";
    if (field.maxLength > 0 && encoder.encode(value).length > field.maxLength) {
      return "最多 " + field.maxLength + " 个 UTF-8 字节，请缩短内容。";
    }
    if (field === domain) {
      const labels = value.split(".");
      if (labels.length < 2 || /^\d+$/.test(labels.at(-1)) ||
          labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
        return "请输入完整域名，例如 app.example.com，不含协议、端口和路径。";
      }
    }
    if (field.name === "privacy_policy_url" && !httpsURL(value)) {
      return "请填写不含账号密码的 HTTPS 链接。";
    }
    if (field === callbacks) {
      const lines = value.split("\n").map(line => line.trim()).filter(Boolean);
      if (lines.length > 10) return "最多填写 10 条回调地址。";
      const seen = new Set();
      for (const [index, line] of lines.entries()) {
        const prefix = "第 " + (index + 1) + " 条：";
        const url = httpsURL(line);
        if (!url || /[*#]/.test(line) || encoder.encode(line).length > 2048) {
          return prefix + "请使用不含通配符、片段或账号密码的 HTTPS 地址，最长 2048 字节。";
        }
        if (domain.value.trim() && url.hostname !== domain.value.trim().toLowerCase()) {
          return prefix + "主机名须与完整域名一致，子域名需单独申请。";
        }
        for (const key of url.searchParams.keys()) {
          if (reserved.has(key)) return prefix + "请移除预留参数 " + key + "。";
        }
        if (seen.has(line)) return prefix + "与前面的地址重复。";
        seen.add(line);
      }
    }
    return "";
  }

  function setProblem(field, message) {
    field.setCustomValidity(message);
    field.setAttribute("aria-invalid", String(Boolean(message)));
    const hint = feedback.get(field);
    if (hint.textContent !== message) hint.textContent = message;
  }

  function validate(field) {
    setProblem(field, problem(field));
  }

  for (const field of form.querySelectorAll("[required]")) {
    const hint = document.createElement("span");
    hint.className = "field-error";
    hint.id = "error-" + field.name;
    hint.setAttribute("aria-live", "polite");
    field.after(hint);
    field.setAttribute("aria-describedby", [field.getAttribute("aria-describedby"), hint.id].filter(Boolean).join(" "));
    feedback.set(field, hint);
    field.addEventListener("input", () => {
      validate(field);
      if (field === domain && callbacks.value) validate(callbacks);
    });
    field.addEventListener("blur", () => validate(field));
  }
  // 回填或自动填充可能没有触发 input，提交前再统一检查一次。
  form.addEventListener("submit", event => {
    feedback.forEach((_, field) => validate(field));
    // URL 编码会放大中文和多行地址，超过服务端 16 KiB 时留在原页供修改。
    if (form.checkValidity()) {
      const body = new URLSearchParams();
      for (const [key, value] of new FormData(form)) body.append(key, value.replace(/\r?\n/g, "\r\n"));
      if (body.toString().length > 16384) {
        const message = "表单编码后超过 16 KiB，请缩短地址或减少回调条数。";
        setProblem(callbacks, message);
      }
    }
    if (!form.reportValidity()) event.preventDefault();
  });
  form.noValidate = true;
})();
