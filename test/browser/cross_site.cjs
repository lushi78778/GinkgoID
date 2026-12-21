// 浏览器只持有登录 Cookie。模拟 RP 后端通过独立请求上下文换码和验签。
const { chromium, request } = require('playwright-core');
const { createHash, randomBytes, createPublicKey, verify } = require('node:crypto');
const assert = require('node:assert/strict');
const [op,rp,token,browserID,secret,second,other,protectedToken,protectedBrowser] = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
let stage='启动';
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
 const api=await request.newContext({ignoreHTTPSErrors:true});
 try {
  async function session(t,b){
   const ctx=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:Number(process.env.GINKGOID_VIEWPORT || 390),height:844}});
   await ctx.addCookies(['session','browser'].map((n,i)=>({name:'__Host-gid2-'+n,value:[t,b][i],url:op+'/',secure:true,httpOnly:true,sameSite:'Lax'})));
   const page=await ctx.newPage();
   page.setDefaultTimeout(6500);
   return page;
  }
  const page=await session(token,browserID);
  const peer=await session(second,other);
  const keys=async()=> (await (await api.get(op+'/jwks.json')).json()).keys;
  const before=await keys();
  assert.equal(before.length,2);
  const nav=async (url,target=page)=>{
   await target.goto(rp);
   await target.evaluate(href=>{const a=document.createElement('a');a.href=href;a.textContent='Go';document.body.append(a)},url);
   await target.getByRole('link',{name:'Go'}).click();
  };
  const callback=async(path,state,target=page)=>{
   await target.waitForURL(rp+path+'?*');
   const u=new URL(target.url());
   assert.equal(u.searchParams.get('state'),state);
   assert.equal(await target.locator('main').textContent(),'RP');
   return u.searchParams;
  };
  const begin=async (target,scope,prompt)=>{
   stage='授权导航';
   const verifier=randomBytes(32).toString('base64url');
   const state=randomBytes(16).toString('hex');
   const q=new URLSearchParams({response_type:'code',client_id:'alpha',redirect_uri:rp+'/cb',state,nonce:state,scope,code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')});
   if(prompt==='zero')q.set('max_age','0');else if(prompt)q.set('prompt',prompt);
   await nav(op+'/authorize?'+q,target);
   return {verifier,state};
  };
  const grant=async (allow,target=page,scope='openid profile offline_access')=>{
   const {verifier,state}=await begin(target,scope,'consent');
   await target.waitForURL(op+'/consent');
   stage='同意回调';
   await target.getByRole('button',{name:allow?'同意授权':'拒绝授权'}).click();
   const params=await callback('/cb',state,target);
   assert.deepEqual(params.getAll('iss'),[op]);
   if(!allow){assert.equal(params.get('error'),'access_denied');return;}
   stage='换码';
   const response=await api.post(op+'/token',{maxRedirects:0,headers:{Authorization:'Basic '+Buffer.from('alpha:'+secret).toString('base64')},form:{grant_type:'authorization_code',code:params.get('code'),redirect_uri:rp+'/cb',code_verifier:verifier}});
   assert.equal(response.status(),200);
   const result=await response.json();
   const [h,p,s]=result.id_token.split('.');
   const decode=x=>JSON.parse(Buffer.from(x,'base64url'));
   const {kid,alg}=decode(h);
   stage='轮换验签';
   assert.equal(alg,'RS256');
   for(const set of [before,await keys()]){
    const key=createPublicKey({key:set.find(k=>k.kid===kid),format:'jwk'});
    assert(verify('RSA-SHA256',Buffer.from(h+'.'+p),key,Buffer.from(s,'base64url')));
   }
   assert.equal(decode(p).nonce,state);
   assert.equal(decode(p).iss,op);
   assert.deepEqual(decode(p).aud,['alpha']);
   return {...result,kid};
  };
  await grant(false);
  const first=await grant(true),next=await grant(true);
  assert.notEqual(first.kid,next.kid);
  const status=async t=>(await api.get(op+'/userinfo',{headers:{Authorization:'Bearer '+t.access_token}})).status();
  // 每次授权独立成族。撤销其中一族，另一族在同一浏览器退出前仍可使用。
  const machine=async(path,form)=>api.post(op+path,{maxRedirects:0,headers:{Authorization:'Basic '+Buffer.from('alpha:'+secret).toString('base64')},form});
  const refresh=refresh_token=>machine('/token',{grant_type:'refresh_token',refresh_token});
  const active=async token=>(await (await machine('/introspect',{token})).json()).active;
  stage='离线刷新与撤销';
  const independent=await grant(true);
  const rotated=await refresh(independent.refresh_token);
  assert.equal(rotated.status(),200);
  const successor=await rotated.json();
  assert.ok(successor.refresh_token && successor.refresh_token!==independent.refresh_token);
  assert.equal(await active(successor.access_token),true);
  assert.equal((await machine('/revoke',{token:successor.refresh_token})).status(),200);
  assert.equal(await active(successor.access_token),false);
  assert.equal(await status(independent),401);
  assert.equal(await status(successor),401);
  assert.equal((await (await refresh(successor.refresh_token)).json()).error,'invalid_grant');
  assert.equal(await status(next),200);
  stage='退出确认';
  await nav(op+'/end-session?'+new URLSearchParams({state:'bye',id_token_hint:first.id_token,post_logout_redirect_uri:rp+'/logout'}));
  assert.equal(await status(first),200);
  await page.getByRole('button',{name:'确认退出'}).click();
  assert.equal((await callback('/logout','bye')).has('iss'),false);
  stage='退出隔离';
  assert.equal(await status(first),401);
  assert.equal(await status(next),401);
  assert.equal((await (await refresh(first.refresh_token)).json()).error,'invalid_grant');
  await page.goto(op+'/account');await page.waitForURL(op+'/login');
  await peer.goto(op+'/account');await peer.waitForURL(op+'/account');
  const protectedPage=await session(protectedToken,protectedBrowser);
  const protectedGrant=await grant(true,protectedPage,'openid profile');
  stage='受保护个人账号撤回';
  await protectedPage.goto(op+'/account');
  assert.equal(await protectedPage.getByText('修改密码',{exact:true}).count(),0);
  await protectedPage.getByRole('checkbox',{name:/撤回 alpha/}).check();
  await protectedPage.getByRole('button',{name:'撤回授权'}).click();
  await protectedPage.getByText('当前没有已授权站点。').waitFor();
  assert.equal(await status(protectedGrant),401);
  const beforeRevision=await grant(true,peer,'openid profile');
  const silentBefore=await begin(peer,'openid profile','none');
  assert.ok((await callback('/cb',silentBefore.state,peer)).get('code'));
  // 已有同意时重新登录必须直接返回 RP，不能被原表单的 CSP 阻断。
  for(const prompt of ['login','zero','']){
   if(!prompt)await peer.context().clearCookies({name:'__Host-gid2-session'});
   const started=await begin(peer,'openid profile',prompt);
   stage='重新登录并复用同意 '+prompt;
   await peer.fill('input[name=username]','sample');
   await peer.click('form[action="/identify"] button');
   await peer.fill('input[name=password]','sample-pass-229');
   await peer.click('form[action="/login"] button');
   assert.ok((await callback('/cb',started.state,peer)).get('code'));
   const cookie=(await peer.context().cookies(op)).find(c=>c.name==='__Host-gid2-browser');
   assert.equal(cookie.value,other);
   assert(cookie.expires>Date.now()/1000+89*86400);
  }
  stage='发布全站授权修订';
  assert.equal((await api.post(op+'/test/advance-authorization-revision')).status(),204);
  assert.equal(await status(beforeRevision),401);
  const silentAfter=await begin(peer,'openid profile','none');
  assert.equal((await callback('/cb',silentAfter.state,peer)).get('error'),'consent_required');
  const afterRevision=await grant(true,peer,'openid profile');
  assert.equal(await status(afterRevision),200);
  console.log('跨站授权、验签轮换、离线刷新与撤销、退出隔离、个人撤回及授权修订后重新同意通过');
 }finally{await api.dispose();await browser.close()}
})().catch(e=>{console.error(stage,e.name);process.exit(1)});
