// 只访问测试进程随机监听的 HTTPS 回环地址。认证器由 Chromium 模拟。
const { chromium } = require('playwright-core');
const { createHmac } = require('node:crypto');
const assert = require('node:assert/strict');
const origin = process.argv[2];
assert.match(origin, /^https:\/\/localhost:\d+$/);

function otp(secret) {
  const bits = [...secret].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(x => parseInt(x, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const hash = createHmac('sha1', key).update(counter).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).padStart(6,'0');
}

(async () => {
 const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
 try {
  const page = await browser.newPage({ignoreHTTPSErrors:true, viewport:{width:390,height:844}});
  page.setDefaultTimeout(8000);
  page.on('response', r => {
    if (r.request().isNavigationRequest() || r.status() >= 400) console.log(new URL(r.url()).pathname, r.status());
  });
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  const click = name => page.getByRole('button',{name,exact:true}).click();
  const fill = (name,value) => page.locator('input[name='+name+']:visible').fill(value);
  const wait = path => page.waitForURL(origin+path);
  const fits = async () => assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  let password='local-only-password';
  const login=async()=>{
    await fill('username','webuser');await click('下一步');
    await fill('password',password);await click('登录');
  };
  const inbox = require('node:readline').createInterface({input:process.stdin});
  const lines = inbox[Symbol.asyncIterator]();
  const ticket = (await lines.next()).value;
  await page.goto(origin+'/register');
  await fill('email','webuser@example.org');await click('发送验证码');
  await page.waitForSelector('[name=code]');await fill('code',(await lines.next()).value);
  await fill('username','webuser');await fill('password',password);
  await page.check('[name=terms]');await page.check('[name=privacy]');await fits();
  await click('完成注册');await wait('/login');await login();await wait('/account');
  await page.goto(origin+'/login');await wait('/account');await fits();
  await click('添加通行密钥');await click('在设备上创建通行密钥');await wait('/login');
  await click('使用通行密钥登录');await wait('/account');
  console.log('Chromium: register, password, account redirect, WebAuthn OK');
  await page.check('form[action="/account/passkey/remove"] [name=confirm]');
  await click('移除通行密钥');await wait('/login');await login();await wait('/account');
  assert.strictEqual(await page.locator('form[action="/account/passkey/remove"]').count(),0);
  await page.locator('summary').click();
  await fill('current',password);password='updated-local-only-password';
  await fill('next',password);await fill('repeat',password);await fits();
  await click('保存新密码');await wait('/login');await login();await wait('/account');
  console.log('Chromium: passkey removal and password replacement OK');
  await click('设置动态验证码');await fits();
  const secret=await page.locator('#secret').textContent();
  const saved=await page.locator('li code').first().textContent();
  const recovery=await page.locator('li code').nth(1).textContent();
  const step=Math.floor(Date.now()/30000);
  await fill('code',otp(secret));await fill('saved',saved);await click('确认启用并重新登录');
  await wait('/login');await login();await wait('/verify');
  await page.goto(origin+'/account');await wait('/login');await login();await wait('/verify');
  while(Math.floor(Date.now()/30000)<=step)await page.waitForTimeout(500);
  await fill('code',otp(secret));await click('验证并登录');await wait('/account');
  await page.setViewportSize({width:1280,height:800});await fits();
  await click('退出当前浏览器');await wait('/login');
  await page.goto(origin+'/account');await wait('/login');
  await login();await wait('/verify');
  await page.getByRole('link',{name:'无法使用验证器？使用恢复码'}).click();
  await wait('/recover');await page.check('[name=confirm]');
  await fill('recovery',recovery);await click('确认恢复');await wait('/verify');
  await page.goto(origin+'/account');await wait('/login');
  await page.goto(origin+'/verify');await click('设置动态验证码');
  const next=await page.locator('#secret').textContent();
  assert(next!==secret);
  await fill('saved',await page.locator('li code').first().textContent());
  await fill('code',otp(next));await click('确认启用并重新登录');await wait('/login');
  console.log('Chromium: ordinary recovery and replacement OK');
  await page.goto(origin+'/setup');
  await fill('ticket',ticket);await fill('email','siteowner@example.org');await click('发送验证码');
  await page.waitForSelector('[name=code]');
  assert(!(await page.content()).includes(ticket));
  await fill('code',(await lines.next()).value);inbox.close();
  await fill('ticket',ticket);await fill('password',password);await click('设置密码并继续登录');
  await fill('password',password);await click('登录');await wait('/verify');
  await click('设置动态验证码');
  const adminSecret=await page.locator('#secret').textContent();
  await fill('saved',await page.locator('li code').first().textContent());
  await fill('code',otp(adminSecret));await click('确认启用并重新登录');await wait('/login');
  console.log('Chromium: administrator bootstrap and MFA enrollment OK');
  console.log('Chromium: TOTP, first-only isolation, logout, mobile and desktop widths OK');
 } finally {await browser.close();}
})().catch(e=>{console.error(e.message);process.exit(1)});
