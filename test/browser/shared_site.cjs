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
    async function start(client) {
      const verifier = randomBytes(32).toString('base64url');
      const state = randomBytes(16).toString('hex');
      const redirect = rp + '/' + client;
      const params = new URLSearchParams({response_type: 'code', client_id: client, redirect_uri: redirect,
        scope: 'openid profile', state, nonce: state, code_challenge_method: 'S256',
        code_challenge: createHash('sha256').update(verifier).digest('base64url')});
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
    await page.locator('input[name=username]:visible').fill('sample');
    await page.getByRole('button', {name: '下一步', exact: true}).click();
    await page.locator('input[name=password]:visible').fill(password);
    await page.getByRole('button', {name: '登录', exact: true}).click();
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
    stage = '另一启用客户端拒绝';
    const forbidden = await start('beta');
    await page.waitForURL(forbidden.redirect + '?*');
    const denied = new URL(page.url()).searchParams;
    assert.equal(denied.get('state'), forbidden.state);
    assert.equal(denied.get('iss'), op);
    assert.equal(denied.get('error'), 'access_denied');
    assert.equal(denied.has('code'), false);
    console.log('无个人邮箱共享账号，白名单内授权换码成功，白名单外活动客户端 access_denied，无授权码');
  } finally {
    await api.dispose();
    await browser.close();
  }
})().catch(err => { console.error(stage, err.name); process.exit(1); });
