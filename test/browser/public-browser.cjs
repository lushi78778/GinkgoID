// 使用空浏览器上下文核对已部署入口。只访问 GET 页面，不提交票据或账号信息。
'use strict';

const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

async function main() {
  const [address, version] = process.argv.slice(2);
  const site = new URL(address);
  assert.equal(site.protocol, 'https:');
  assert.equal(site.href, site.origin + '/');
  assert.match(version, /^v\d+\.\d+\.\d+(?:-[a-z]+(?:\.\d+)?)?$/);
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    for (const width of [390, 1280]) {
      // 保持默认 TLS 验证，两个视口分别建立新的浏览器上下文。
      const context = await browser.newContext({ viewport: { width, height: 844 } });
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(8000);
        const url = path => site.origin + path;
        const get = async (path, status = 200) => {
          const response = await page.goto(url(path), { waitUntil: 'domcontentloaded' });
          assert.equal(response.status(), status, path);
          assert.equal(new URL(page.url()).origin, site.origin, path);
          return response;
        };
        const login = await get('/login');
        await page.getByRole('heading', { name: '登录 GinkgoID', exact: true }).waitFor();
        const pageChrome = await page.locator('body > header, body > footer').allTextContents();
        assert.ok(pageChrome.some(part => part.includes(version)));
        assert.match(login.headers()['cache-control'], /no-store/);
        assert.ok(login.headers()['strict-transport-security']);
        await page.keyboard.press('Tab');
        assert.equal(await page.locator(':focus').innerText(), '跳至主要内容');
        await page.keyboard.press('Enter');
        assert.equal(await page.locator(':focus').getAttribute('id'), 'main');
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);

        await get('/account');
        assert.equal(new URL(page.url()).pathname, '/login');
        await get('/setup');
        await page.getByRole('heading', { name: '初始化管理员', exact: true }).waitFor();
        for (const [path, heading] of [['/terms', 'GinkgoID 账号服务协议'], ['/privacy', 'GinkgoID 个人信息处理规则']]) {
          await get(path);
          await page.locator('article').getByRole('heading', { name: heading, exact: true }).waitFor();
        }
        for (const path of ['/livez', '/readyz', '/.well-known/openid-configuration', '/jwks.json', '/metrics']) {
          const response = await context.request.get(url(path));
          assert.equal(response.status(), path === '/metrics' ? 404 : 200, path);
          if (path.endsWith('openid-configuration')) {
            const discovery = await response.json();
            assert.equal(discovery.issuer, site.origin);
            assert.equal(discovery.jwks_uri, url('/jwks.json'));
          }
          if (path === '/jwks.json') {
            assert.ok((await response.json()).keys.some(key => key.kty === 'RSA' && key.kid));
          }
        }
        console.log(`Chromium ${width}×844 PASS ${site.origin} ${version}`);
      } finally {
        await context.close();
      }
    }
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
