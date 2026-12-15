/* 处理页面通用交互，包括密码显隐、复制、提交提示和防重复点击。
   表单校验和防重复提交只改善交互，服务器仍要校验每个请求。 */
(function () {
  "use strict";

  // 无脚本时保留完整说明，服务端始终校验高风险操作的目标编号。
  const manage = document.querySelector("form#manage[data-subject]");
  if (manage) {
    const choice = manage.elements.namedItem("action");
    const updateAction = () => {
      for (const note of manage.querySelectorAll("[data-action-note]")) {
        note.hidden = !note.dataset.actionNote.split(" ").includes(choice.value);
      }
      const submit = manage.querySelector('button[type="submit"], button:not([type])');
      submit.classList.toggle("destructive", choice.value === "delete");
      submit.textContent = choice.value === "delete" ? "永久删除" : "确认操作";
    };
    choice.addEventListener("change", () => {
      manage.elements.namedItem("confirm").value = "";
      updateAction();
    });
    window.addEventListener("pageshow", updateAction);
    updateAction();
  }

  if (document.body.hasAttribute("data-browser-ready")) {
    try {
      window.sessionStorage.removeItem("ginkgoid-browser-init-tried");
    } catch (_) {}
  }

  // 页面进入后台时计时器可能暂停，恢复显示后按实际经过的时间计算。
  for (const button of document.querySelectorAll("[data-resend-seconds]")) {
    const label = button.textContent;
    const deadline = Date.now() + Number(button.dataset.resendSeconds) * 1000;
    let timer;
    function tick() {
      window.clearTimeout(timer);
      const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      button.disabled = left > 0;
      button.textContent = left ? Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0") + " 后可重发" : label;
      if (left) timer = window.setTimeout(tick, 1000);
    }
    window.addEventListener("pageshow", tick);
    tick();
  }

  for (const control of document.querySelectorAll("[data-password-control]")) {
    const field = control.querySelector("input");
    const toggle = control.querySelector("button");
    if (!field || !toggle) continue;

    // 切换和历史恢复共用同一状态更新，按钮名称描述下一步动作。
    function setVisible(visible) {
      field.type = visible ? "text" : "password";
      toggle.textContent = visible ? "隐藏" : "显示";
      toggle.setAttribute("aria-label", visible ? "隐藏密码" : "显示密码");
    }
    toggle.hidden = false;
    toggle.addEventListener("click", function () {
      setVisible(field.type === "password");
    });
    window.addEventListener("pagehide", function (event) {
      if (event.persisted) setVisible(false);
    });
  }

  if (navigator.clipboard) {
    for (const button of document.querySelectorAll("[data-copy]")) {
      const source = document.getElementById(button.dataset.copy);
      if (!source) continue;

      const group = button.closest("[data-copy-group]");
      const status = group?.querySelector("[role=status]");
      const label = button.textContent.trim();
      let timer;
      button.hidden = false;
      button.addEventListener("click", async function () {
        let message;
        try {
          await navigator.clipboard.writeText(source.textContent.trim());
          message = "已复制";
        } catch {
          message = "请手动复制";
        }
        if (status) status.textContent = message;
        button.textContent = message;
        window.clearTimeout(timer);
        timer = window.setTimeout(function () {
          button.textContent = label;
          if (status) status.textContent = "";
        }, 1800);
      });
    }
  }

  document.addEventListener("submit", function (event) {
    if (event.defaultPrevented) return;
    const form = event.target;
    if (form.dataset.submitting !== undefined) {
      event.preventDefault();
      return;
    }
    const action = event.submitter?.value;
    for (const field of form.querySelectorAll("[data-required-on]")) {
      const missing = field.type === "checkbox" ? !field.checked : !field.value.trim();
      if (field.dataset.requiredOn === action && missing) {
        event.preventDefault();
        field.setCustomValidity(field.dataset.requiredMessage);
        field.reportValidity();
        field.setCustomValidity("");
        return;
      }
    }
    let message = event.submitter?.dataset.confirm || form.dataset.confirm;
    if (form.id === "manage" && form.dataset.subject) {
      const choice = form.elements.namedItem("action");
      const field = form.elements.namedItem("confirm");
      if (["delete", "promote"].includes(choice.value) && field.value.trim() !== form.dataset.subject) {
        event.preventDefault();
        field.setCustomValidity("请完整输入目标账号编号");
        field.reportValidity();
        field.setCustomValidity("");
        return;
      }
      message = "确认对账号 " + form.dataset.subject + " 执行「" + choice.selectedOptions[0].textContent + "」？";
      if (choice.value === "delete") message += "此操作无法撤销。";
    }
    if (message && !window.confirm(message)) {
      event.preventDefault();
      return;
    }
    form.dataset.submitting = "";
    form.setAttribute("aria-busy", "true");
  });

  // 浏览器可能将整页保留在前进后退缓存中。移除凭据和二维码，避免恢复页面时再次展示。
  window.addEventListener("pagehide", function (event) {
    if (!event.persisted) return;
    for (const panel of document.querySelectorAll("[data-sensitive]")) {
      panel.textContent = "已离开凭据页，敏感内容已清除。";
    }
    for (const field of document.querySelectorAll('[data-password-control] input, input[type="password"], input[autocomplete="one-time-code"]')) {
      field.value = "";
    }
  });

  window.addEventListener("pageshow", function () {
    for (const form of document.querySelectorAll("form[data-submitting]")) {
      delete form.dataset.submitting;
      form.removeAttribute("aria-busy");
    }
  });
})();
