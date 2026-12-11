(function () {
  "use strict";
  const baseIntervalMs = 15000;
  const maxBackoffMs = 60000;
  let pending = false;
  let delayMs = baseIntervalMs;
  let timerId = 0;
  let nextCheckAt = 0;

  function schedule(ms) {
    window.clearTimeout(timerId);
    nextCheckAt = performance.now() + ms;
    timerId = window.setTimeout(check, ms);
  }

  async function check() {
    if (pending || document.hidden) {
      schedule(delayMs);
      return;
    }
    pending = true;
    try {
      const response = await fetch("/session", { cache: "no-store", signal: AbortSignal.timeout(5000) });
      if (response.status === 401) {
        window.location.replace("/?authorization_ended=1");
        return;
      }
      if (response.status === 409) {
        window.location.reload();
        return;
      }
      if (response.ok) {
        delayMs = baseIntervalMs;
      } else {
        // 遇到 429 或 5xx 临时故障时静默指数退避，绝不整页刷新制造雪崩。
        delayMs = Math.min(delayMs * 2, maxBackoffMs);
      }
    } catch {
      delayMs = Math.min(delayMs * 2, maxBackoffMs);
    } finally {
      pending = false;
    }
    schedule(delayMs);
  }

  schedule(baseIntervalMs);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !pending && performance.now() >= nextCheckAt) check();
  });
})();
