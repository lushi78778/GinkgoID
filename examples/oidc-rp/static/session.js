(function () {
  "use strict";
  let pending = false;
  async function check() {
    if (pending || document.hidden) return;
    pending = true;
    try {
      const response = await fetch("/session", { cache: "no-store", signal: AbortSignal.timeout(5000) });
      if (response.status === 401) {
        window.location.replace("/?authorization_ended=1");
      } else if (response.status === 409 || response.status >= 500) {
        window.location.reload();
      }
    } catch {
      // 页面重新可见或网络恢复后会再次核验。
    } finally {
      pending = false;
    }
  }
  window.setInterval(check, 5000);
  document.addEventListener("visibilitychange", check);
})();
