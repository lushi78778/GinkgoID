(function () {
  "use strict";
  function initBrowser() {
    return fetch("/browser/init", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Ginkgo-Browser-Init": "1" }
    }).then(function (resp) {
      if (resp.status === 204) {
        window.location.reload();
      }
    });
  }
  if (navigator.locks && typeof navigator.locks.request === "function") {
    navigator.locks.request("ginkgoid-browser-init", initBrowser);
  } else {
    initBrowser();
  }
})();
