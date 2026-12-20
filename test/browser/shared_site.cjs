// 对两个真实登记的客户端验证同一共享账号。仅使用隔离测试库。
const { chromium, request } = require('playwright-core');
const { createHash, randomBytes } = require('node:crypto');
const assert = require('node:assert/strict');
const [op, rp, secret, password] = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
let stage = '启动';
(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
  const api = await request.newContext({ignoreHTTPSErrors: true});
  try {
    const page = await browser.newPage({ignoreHTTPSErrors: true});
    page.setDefaultTimeout(10000);
    async function start(client, prompt, maxAge) {
      const verifier = randomBytes(32).toString('base64url');
      const state = randomBytes(16).toString('hex');
      const redirect = rp + '/' + client;
      const params = new URLSearchParams({response_type: 'code', client_id: client, redirect_uri: redirect,
        scope: 'openid profile', state, nonce: state, code_challenge_method: 'S256',
        code_challenge: createHash('sha256').update(verifier).digest('base64url')});
      if (prompt) params.set('prompt', prompt);
      if (maxAge !== undefined) params.set('max_age', String(maxAge));
      await page.goto(rp);
      await page.evaluate(url => {
        const a = document.createElement('a');
        a.href = url;
        a.textContent = '授权';
        document.body.append(a);
      }, op + '/authorize?' + params);
      await page.getByRole('link', {name: '授权'}).click();
      return {verifier, state, redirect};
    }
    stage = '共享账号真实登录';
    const permit = await start('alpha');
    async function login() {
      await page.locator('input[name=username]:visible').fill('sample');
      await page.getByRole('button', {name: '下一步', exact: true}).click();
      await page.locator('input[name=password]:visible').fill(password);
      await page.getByRole('button', {name: '登录', exact: true}).click();
    }
    await login();
    stage = '白名单内换码';
    await page.getByRole('button', {name: '同意授权'}).click();
    await page.waitForURL(permit.redirect + '?*');
    const granted = new URL(page.url()).searchParams;
    assert.equal(granted.get('state'), permit.state);
    assert.equal(granted.get('iss'), op);
    assert.ok(granted.get('code'));
    const token = await api.post(op + '/token', {headers: {Authorization: 'Basic ' + Buffer.from('alpha:' + secret).toString('base64')},
      form: {grant_type: 'authorization_code', code: granted.get('code'), redirect_uri: permit.redirect, code_verifier: permit.verifier}});
    assert.equal(token.status(), 200);
    const info = await api.get(op + '/userinfo', {headers: {Authorization: 'Bearer ' + (await token.json()).access_token}});
    assert.equal(info.status(), 200);
    assert.equal((await info.json()).preferred_username, 'sample');
    stage = '同一浏览器静默续接';
    const renewal = await start('alpha', 'none');
    await page.waitForURL(renewal.redirect + '?*');
    const renewed = new URL(page.url()).searchParams;
    assert.equal(renewed.get('state'), renewal.state);
    assert.equal(renewed.get('iss'), op);
    assert.ok(renewed.get('code'));
    assert.notEqual(renewed.get('code'), granted.get('code'));
    const renewedToken = await api.post(op + '/token', {headers: {Authorization: 'Basic ' + Buffer.from('alpha:' + secret).toString('base64')},
      form: {grant_type: 'authorization_code', code: renewed.get('code'), redirect_uri: renewal.redirect, code_verifier: renewal.verifier}});
    assert.equal(renewedToken.status(), 200);
    stage = '静默请求不得弹出重新登录页';
    const silent = await start('alpha', 'none', 0);
    await page.waitForURL(silent.redirect + '?*');
    const needsLogin = new URL(page.url()).searchParams;
    assert.equal(needsLogin.get('error'), 'login_required');
    assert.equal(needsLogin.get('state'), silent.state);
    assert.equal(needsLogin.has('code'), false);
    // 两种强制登录都只要求一次重新验证。共享身份的新会话仍需单独同意。
    for (const [prompt, age] of [['login', undefined], [undefined, 0]]) {
      stage = prompt ? 'prompt=login' : 'max_age=0';
      const again = await start('alpha', prompt, age);
      await page.waitForURL(op + '/reauth');
      await login();
      await page.waitForURL(op + '/consent');
      await page.getByRole('button', {name: '同意授权'}).click();
      await page.waitForURL(again.redirect + '?*');
      const params = new URL(page.url()).searchParams;
      assert.equal(params.get('state'), again.state);
      assert.ok(params.get('code'));
    }
    stage = '另一启用客户端拒绝';
    const forbidden = await start('beta');
    await page.waitForURL(forbidden.redirect + '?*');
    const denied = new URL(page.url()).searchParams;
    assert.equal(denied.get('state'), forbidden.state);
    assert.equal(denied.get('iss'), op);
    assert.equal(denied.get('error'), 'access_denied');
    assert.equal(denied.has('code'), false);
    console.log('无个人邮箱共享账号，白名单内首次同意、静默续接及换码，白名单外返回 access_denied');
  } finally {
    await api.dispose();
    await browser.close();
  }
})().catch(err => { console.error(stage, err.name); process.exit(1); });
