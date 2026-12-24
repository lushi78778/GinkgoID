// 在 Chromium 中模拟华为的跨站授权页和 302 回调。
const assert = require('node:assert/strict');
const readline = require('node:readline');
const { chromium } = require('playwright-core');

const origin = process.argv[2];
assert.match(origin, /^https:\/\/localhost:\d+$/);
const authorize = 'https://oauth-login.cloud.huawei.com/oauth2/v3/authorize';

(async () => {
  const inbox = readline.createInterface({ input: process.stdin });
  const lines = inbox[Symbol.asyncIterator]();
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    page.setDefaultTimeout(8000);
    page.on('response', response => {
      if (response.request().isNavigationRequest()) {
        const url = new URL(response.url());
        console.log(response.status(), url.host + url.pathname);
      }
    });
    page.on('requestfailed', request => {
      if (request.isNavigationRequest()) {
        const url = new URL(request.url());
        console.log(request.failure()?.errorText, url.host + url.pathname);
      }
    });
    page.on('console', message => {
      if (message.type() === 'error') console.log(message.text());
    });
    let callbacks = 0;
    // CDP 拦截导航的每一次重定向请求，Playwright 路由只匹配重定向链的首个请求。
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Fetch.enable', { patterns: [{ urlPattern: 'https://oauth-login.cloud.huawei.com/*' }] });
    cdp.on('Fetch.requestPaused', async ({ requestId, request }) => {
      try {
        const requestURL = new URL(request.url);
        assert.equal(requestURL.origin + requestURL.pathname, authorize);
        const params = requestURL.searchParams;
        assert.equal(params.get('redirect_uri'), origin + '/auth/huawei/callback');
        assert.equal(params.get('scope'), 'openid');
        assert.equal(params.get('code_challenge_method'), 'S256');
        const callback = new URL(params.get('redirect_uri'));
        callback.searchParams.set('code', 'mock');
        callback.searchParams.set('state', params.get('state'));
        callbacks++;
        await cdp.send('Fetch.fulfillRequest', {
          requestId, responseCode: 302, responseHeaders: [{ name: 'Location', value: callback.href }],
        });
      } catch (error) {
        console.error(error);
        await cdp.send('Fetch.failRequest', { requestId, errorReason: 'Aborted' });
      }
    });

    await page.goto(origin + '/register');
    await page.getByRole('button', { name: '使用 华为账号 注册', exact: true }).click();
    await page.waitForURL(origin + '/auth/huawei/signup/confirm');
    await page.locator('input[name=email]').fill('huawei-browser@example.org');
    await page.getByRole('button', { name: '发送验证码', exact: true }).click();
    const emailCode = (await lines.next()).value;
    assert.match(emailCode, /^\d{8}$/);
    await page.locator('input[name=code]').fill(emailCode);
    await page.locator('input[name=username]').fill('huaweibrowser');
    await page.locator('input[name=password]').fill('local-only-password');
    await page.check('[name=terms]');
    await page.check('[name=privacy]');
    await page.getByRole('button', { name: '完成注册', exact: true }).click();
    await page.waitForURL(origin + '/login');

    await page.getByRole('button', { name: '使用 华为账号 登录', exact: true }).click();
    await page.waitForURL(origin + '/account');
    await page.getByRole('heading', { name: '我的账号', exact: true }).waitFor();
    await page.getByText('确认解除 华为账号 关联', { exact: true }).waitFor();
    assert.equal(callbacks, 2);
    console.log('Chromium: Huawei sign-up, redirect cookies and linked sign-in OK');
  } finally {
    inbox.close();
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
