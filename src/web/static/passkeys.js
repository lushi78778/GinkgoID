/* 在 Go 表单和浏览器 WebAuthn API 之间转换数据。
   服务端先提供挑战，设备返回对挑战的响应，再由服务端验签并消费挑战。 */
(() => {
  let activeAbort;
  function nextSignal() {
    if (activeAbort) activeAbort.abort();
    activeAbort = typeof AbortController === "function" ? new AbortController() : null;
    return activeAbort ? activeAbort.signal : undefined;
  }
  window.addEventListener("pagehide", () => {
    if (activeAbort) activeAbort.abort();
  });

  function decode(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    return Uint8Array.from(atob(padded), (x) => x.charCodeAt(0));
  }

  function encode(value) {
    if (!value) return undefined;
    return btoa(Array.from(new Uint8Array(value), (x) => String.fromCharCode(x)).join(""))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function publicKeyOptions(options, register) {
    const parser = register
      ? PublicKeyCredential.parseCreationOptionsFromJSON
      : PublicKeyCredential.parseRequestOptionsFromJSON;
    if (parser) return parser.call(PublicKeyCredential, options);
    options.challenge = decode(options.challenge);
    if (register) options.user.id = decode(options.user.id);
    for (const descriptor of options.excludeCredentials || options.allowCredentials || []) {
      descriptor.id = decode(descriptor.id);
    }
    return options;
  }

  function credentialJSON(credential) {
    if (typeof credential.toJSON === "function") return credential.toJSON();
    const response = credential.response;
    return {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: encode(response.clientDataJSON),
        attestationObject: encode(response.attestationObject),
        transports: response.getTransports?.(),
        authenticatorData: encode(response.authenticatorData),
        signature: encode(response.signature),
        userHandle: encode(response.userHandle),
      },
    };
  }

  async function post(form, fields) {
    const response = await fetch(form.action, {
      method: "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      body: fields,
    });
    if (!response.headers.get("content-type")?.includes("application/json")) {
      throw new Error("页面已失效，请重新打开后重试。");
    }
    const payload = await response.json();
    if (!response.ok) {
      throw new Error(payload.message || payload.error_description || "无法使用通行密钥，请稍后重试。");
    }
    return payload;
  }

  for (const form of document.querySelectorAll("[data-passkey]")) {
    const status = form.querySelector("[data-passkey-status]");
    const button = form.querySelector("button[type=submit]");
    const showStatus = (message) => {
      status.textContent = message;
      status.hidden = !message;
    };
    if (!window.PublicKeyCredential || !navigator.credentials) {
      button.disabled = true;
      showStatus("此浏览器或当前网址不支持通行密钥。");
      continue;
    }
    const register = form.dataset.passkey === "register";
    const password = form.elements.current_password;
    const initialLabel = button.textContent;
    let registration;
    function resetRegistration() {
      registration = undefined;
      form.elements.challenge.value = "";
      if (!password) { button.textContent = initialLabel; return; }
      password.disabled = false;
      password.closest("label").hidden = false;
      button.textContent = initialLabel;
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      form.setAttribute("aria-busy", "true");
      let navigating = false;
      try {
        const fields = new URLSearchParams(new FormData(form));
        if (register && !registration) {
          fields.set("action", "passkey-register-begin");
          const start = await post(form, fields);
          registration = {
            challenge: start.challenge,
            options: { publicKey: publicKeyOptions(start.options.publicKey, true) },
          };
          // 新版使用近期正式会话复核，旧页面仍需先确认密码。
          if (!password) {
            button.textContent = "在设备上创建通行密钥";
            showStatus("请再次点击，在设备上确认。");
            return;
          }
          password.value = "";
          password.disabled = true;
          password.closest("label").hidden = true;
          button.textContent = "在设备上创建通行密钥";
          showStatus("密码已确认。点击「在设备上创建通行密钥」完成设置。");
          return;
        }

        showStatus("请在设备上确认通行密钥。");
        if (register) {
          // 直接在本次点击中调用 WebAuthn，保留浏览器要求的用户手势。
          const credential = await navigator.credentials.create({
            ...registration.options,
            signal: nextSignal(),
          });
          if (!credential) {
            showStatus("操作已取消，可以重试。");
            return;
          }
          fields.set("action", "passkey-register-finish");
          fields.set("challenge", registration.challenge);
          fields.set("response", JSON.stringify(credentialJSON(credential)));
          try {
            await post(form, fields);
          } catch (error) {
            resetRegistration();
            throw error;
          }
          navigating = true;
          window.location.assign("/account");
          return;
        }

        fields.set("method", "passkey-begin");
        const start = await post(form, fields);
        const credential = await navigator.credentials.get({
          publicKey: publicKeyOptions(start.options.publicKey, false),
          signal: nextSignal(),
        });
        if (!credential) {
          showStatus("操作已取消，可以重试。");
          return;
        }
        form.elements.challenge.value = start.challenge;
        form.elements.response.value = JSON.stringify(credentialJSON(credential));
        navigating = true;
        HTMLFormElement.prototype.submit.call(form);
      } catch (error) {
        const message = error instanceof DOMException ? {
          AbortError: "上次通行密钥验证已中止，请重试。",
          NotAllowedError: "未完成设备验证。可以重试，或选择其他登录方式。",
          InvalidStateError: "该设备上已有此账号的通行密钥，请换一个设备或密码管理器。",
          SecurityError: "当前网址或浏览器不允许使用通行密钥，请从身份服务的 HTTPS 页面重试。",
          NotSupportedError: "设备或密码管理器不支持所需的通行密钥功能。",
        }[error.name] : error.message;
        showStatus(message || "通行密钥操作未完成，请重试。");
      } finally {
        if (!navigating) {
          button.disabled = false;
          form.removeAttribute("aria-busy");
        }
      }
    });

    window.addEventListener("pageshow", () => {
      button.disabled = false;
      form.removeAttribute("aria-busy");
    });
  }
})();
