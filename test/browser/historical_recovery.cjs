// 使用真实 HTTPS 页面复核恢复后冻结的历史身份，凭据由用户在浏览器重新建立。
const { chromium } = require('playwright-core');
const { createHmac } = require('node:crypto');
const assert = require('node:assert/strict');
const origin = process.argv[2];
assert.match(origin, /^https:\/\/localhost:\d+$/);
function otp(secret) {
  const bits = [...secret].map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map(x => parseInt(x,2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
  const hash = createHmac('sha1',key).update(counter).digest();
  return String((hash.readUInt32BE(hash[19]&15)&0x7fffffff)%1000000).padStart(6,'0');
}
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  const inbox=require('node:readline').createInterface({input:process.stdin});
  const lines=inbox[Symbol.asyncIterator]();
  try{
    const admin=await browser.newPage({ignoreHTTPSErrors:true,viewport:{width:390,height:844}});
    const user=await browser.newPage({ignoreHTTPSErrors:true,viewport:{width:390,height:844}});
    const click=(p,name)=>p.getByRole('button',{name,exact:true}).click();
    const fill=(p,name,value)=>p.locator('input[name='+name+']:visible').fill(value);
    const wait=(p,path)=>p.waitForURL(origin+path);
    const login=async(p,name,pw)=>{
      await p.goto(origin+'/login');
      await fill(p,'username',name);await click(p,'下一步');
      await fill(p,'password',pw);await click(p,'登录');
    };
    await login(admin,'newowner','admin-password-123');
    await wait(admin,'/verify');
    const secret=(await lines.next()).value;
    await fill(admin,'code',otp(secret));await click(admin,'验证并登录');
    await wait(admin,'/account');
    await admin.goto(origin+'/admin/users');
    const row=admin.locator('section.panel').filter({has:admin.getByRole('heading',{name:'sample',exact:true})});
    await row.getByText('历史快照冻结账号。原有会话、密码和角色均已失效。',{exact:true}).waitFor();
    assert.equal(await row.locator('option[value="enable"]').count(),0);
    await row.locator('[name=reason]').fill('独立核对历史身份及邮箱');
    await row.locator('[name=confirm]').check();
    await click(row,'批准历史账号重建');
    await row.getByText(/复核有效截止/).waitFor();
    await user.goto(origin+'/forgot');
    await fill(user,'email','history@example.org');await click(user,'发送重置验证码');
    await fill(user,'code',(await lines.next()).value);
    await fill(user,'password','reconstructed-password-123');await fill(user,'repeat','reconstructed-password-123');
    await user.locator('[name=terms]').check();await user.locator('[name=privacy]').check();
    await click(user,'确认重置密码');await wait(user,'/login');
    await login(user,'sample','reconstructed-password-123');await wait(user,'/verify');
    await click(user,'设置动态验证码');
    const newSecret=await user.locator('#secret').textContent();
    const saved=await user.locator('li code').first().textContent();
    const step=Math.floor(Date.now()/30000);
    await fill(user,'code',otp(newSecret));await fill(user,'saved',saved);
    await click(user,'确认启用动态验证码');await wait(user,'/login');
    await login(user,'sample','reconstructed-password-123');await wait(user,'/verify');
    while(Math.floor(Date.now()/30000)<=step)await user.waitForTimeout(500);
    await fill(user,'code',otp(newSecret));await click(user,'验证并登录');await wait(user,'/account');
    assert.equal((await user.goto(origin+'/admin/users')).status(),403);
    await admin.reload();
    await row.getByRole('heading',{name:'sample',exact:true}).waitFor();
    assert.equal(await row.getByText(/历史快照冻结账号/).count(),0);
    assert.equal(await row.locator('option[value=disable]').count(),1);
    console.log('Chromium: historical review, fresh email proof, password and MFA rebuilt, no old admin privileges');
  }finally{inbox.close();await browser.close();}
})().catch(err=>{console.error(err.message);process.exit(1);});
