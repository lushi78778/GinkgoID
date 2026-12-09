(() => {
  function decode(value) {
    return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (x) => x.charCodeAt(0));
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
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled) return;
      button.disabled = true;
      showStatus("请在设备上确认通行密钥。");
      try {
        const register = form.dataset.passkey === "register";
        const fields = new URLSearchParams(new FormData(form));
        fields.set(register ? "action" : "method", register ? "passkey-register-begin" : "passkey-begin");
        const start = await post(form, fields);
        const options = { publicKey: publicKeyOptions(start.options.publicKey, register) };
        const credential = register ? await navigator.credentials.create(options) : await navigator.credentials.get(options);
        if (!credential) {
          showStatus("通行密钥操作已取消。");
          return;
        }
        const response = JSON.stringify(credentialJSON(credential));
        if (register) {
          fields.set("action", "passkey-register-finish");
          fields.set("challenge", start.challenge);
          fields.set("response", response);
          await post(form, fields);
          window.location.assign(form.action);
        } else {
          form.elements.challenge.value = start.challenge;
          form.elements.response.value = response;
          HTMLFormElement.prototype.submit.call(form);
        }
      } catch (error) {
        showStatus(error instanceof DOMException
          ? "通行密钥操作未完成。请重试或换一种登录方式。"
          : error.message);
      } finally {
        button.disabled = false;
      }
    });
  }
})();
