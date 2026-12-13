/* 初始化匿名浏览器标识。页面收到 204 后刷新，让服务端读取新 Cookie。
   同一标签页留一次尝试标记，避免浏览器拒收 Cookie 时不断自动刷新。 */
(function () {
  "use strict";
  var guardKey = "ginkgoid-browser-init-tried";
  function showFailure(message) {
    var notice = document.querySelector("[data-browser-init-status]");
    if (notice) {
      notice.textContent = message;
      notice.className = "error-box";
      notice.setAttribute("role", "alert");
    }
  }
  function initBrowser() {
    try {
      if (window.sessionStorage && window.sessionStorage.getItem(guardKey) === "1") {
        window.sessionStorage.removeItem(guardKey);
        showFailure("无法写入站点 Cookie，请检查浏览器隐私设置后重试。");
        return Promise.resolve();
      }
    } catch (_) {
      // sessionStorage 不可用时继续尝试单次初始化。
    }
    return fetch("/browser/init", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Ginkgo-Browser-Init": "1" }
    }).then(function (resp) {
      if (resp.status === 204) {
        try {
          if (window.sessionStorage) {
            window.sessionStorage.setItem(guardKey, "1");
          }
        } catch (_) {}
        window.location.reload();
        return;
      }
      showFailure("暂时无法初始化浏览器会话，请稍后刷新页面重试。");
    }).catch(function () {
      showFailure("网络连接异常，请刷新页面重试。");
    });
  }
  if (navigator.locks && typeof navigator.locks.request === "function") {
    navigator.locks.request("ginkgoid-browser-init", initBrowser);
  } else {
    initBrowser();
  }
})();
