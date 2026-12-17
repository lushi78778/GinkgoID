// 仅改写本地表单响应的历史记录。刷新回到安全入口，不重放上次 POST。
const entry = document.body.dataset.restart;
if (entry) history.replaceState(null, '', entry);
const alertBox = document.querySelector('[role="alert"]');
if (alertBox) alertBox.focus();
