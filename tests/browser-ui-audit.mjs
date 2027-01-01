import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
const port=18765,base='http://127.0.0.1:'+port;
const server=spawn('python3',['-m','http.server',String(port),'--bind','127.0.0.1'],{stdio:'ignore'});
let browser;
try{
  for(let i=0;i<100;i++){try{if((await fetch(base)).ok)break;}catch{}await new Promise(r=>setTimeout(r,50));}
  browser=await chromium.launch({headless:true});
  for(const width of [360,1280]){
    const page=await browser.newPage({viewport:{width,height:900},serviceWorkers:'block',acceptDownloads:true});
    const errors=[];page.on('pageerror',e=>errors.push(e.message));

    await page.route('**/*',route=>route.request().url().startsWith(base)?route.continue():route.abort());
    await page.goto(base+'/projects.html');
    assert.equal(await page.locator('#project-grid .card:visible').count(),20);
    await page.getByRole('button',{name:'Security · 8'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),8);
    assert.equal(await page.getByRole('button',{name:'Security · 8'}).getAttribute('aria-pressed'),'true');
    await page.getByRole('searchbox',{name:'Search products'}).fill('vault');
    assert.equal(await page.locator('#project-grid .card:visible').count(),2);
    await page.getByRole('searchbox',{name:'Search products'}).fill('zzzz');
    assert.equal(await page.locator('#project-empty').isVisible(),true);
    await page.getByRole('button',{name:'Clear search'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),8);
    await page.getByRole('button',{name:'All 20'}).click();
    assert.equal(await page.locator('#project-grid .card:visible').count(),20);
    assert.equal(await page.getByText('96 Dropoo',{exact:true}).count(),0);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.screenshot({path:'frontend-projects-'+width+'.png',fullPage:true});
    assert.deepEqual(errors,[]);
    await page.close();
  }
  // Browser-level first-login/dashboard regression with a synthetic device assertion
  // and mocked same-origin API. Real WebAuthn hardware is covered later.
  const authPage=await browser.newPage({viewport:{width:360,height:900}});
  let optionsCalls=0,verifyCalls=0,meCalls=0,logoutCalls=0;
  await authPage.route('**/*',route=>route.request().url().startsWith(base)?route.continue():route.abort());
  await authPage.addInitScript(()=>{
   Object.defineProperty(window,'PublicKeyCredential',{value:function(){},configurable:true});
   Object.defineProperty(navigator.credentials,'get',{value:async()=>({id:'fixture',type:'public-key',response:{clientDataJSON:new Uint8Array([1]).buffer,authenticatorData:new Uint8Array([2]).buffer,signature:new Uint8Array([3]).buffer,userHandle:null}}),configurable:true});
  });
  await authPage.route(base+'/auth/**',async route=>{
   const path=new URL(route.request().url()).pathname;
   let data;
   if(path==='/auth/login/options'){optionsCalls++;assert.deepEqual(route.request().postDataJSON(),{username:'fixture'});data={ok:true,challengeId:'fixture',publicKey:{challenge:'AQ',allowCredentials:[{id:'AQ',type:'public-key'}],rpId:'localhost'}}}
   else if(path==='/auth/login/verify'){verifyCalls++;assert.equal(route.request().postDataJSON().challengeId,'fixture');data={ok:true,username:'fixture'}}
   else if(path==='/auth/me'){meCalls++;data={ok:true,username:'fixture',name:'Synthetic User',devices_registered:1}}
   else if(path==='/auth/logout'){logoutCalls++;data={ok:true,signed_out:true}}
   else return route.fulfill({status:404,body:'{}'});
   return route.fulfill({json:data});
  });
  await authPage.route(base+'/dashboard',route=>route.fulfill({status:302,headers:{location:base+'/dashboard.html'}}));
  await authPage.goto(base+'/signin.html');
  assert.equal(await authPage.locator('#code, #email, #phone').count(),0);
  await authPage.locator('#account').fill('fixture');
  await authPage.locator('#go').click();
  await authPage.waitForURL('**/dashboard.html');await authPage.getByText('Welcome.',{exact:true}).waitFor();
  assert.equal(optionsCalls,1);assert.equal(verifyCalls,1);assert.equal(meCalls,1);
  assert.equal(await authPage.evaluate(()=>['msr4096_session','msr_token','msr4096_token','msr4096_user'].some(k=>localStorage.getItem(k)||sessionStorage.getItem(k))),false);
  await authPage.locator('#startSignOut').click();await authPage.waitForURL('**/signin.html');
  assert.equal(logoutCalls,1);await authPage.locator('#showRecovery').click();
  assert.equal(await authPage.locator('#recoveryPhrase').count(),0);
  // Enrolment sends no identity fields and cannot display an account before a second proof.
  const signupPage=await browser.newPage({viewport:{width:360,height:900}});
  const id='msr-'+'a'.repeat(32),calls=[];
  await signupPage.route('**/*',route=>route.request().url().startsWith(base)?route.continue():route.abort());
  await signupPage.addInitScript(()=>{
    Object.defineProperty(window,'PublicKeyCredential',{value:function(){},configurable:true});
    Object.defineProperty(navigator.credentials,'create',{value:async()=>({id:'fixture',type:'public-key',response:{clientDataJSON:new Uint8Array([1]).buffer,attestationObject:new Uint8Array([2]).buffer}}),configurable:true});
    Object.defineProperty(navigator.credentials,'get',{value:async()=>({id:'fixture',type:'public-key',response:{clientDataJSON:new Uint8Array([1]).buffer,authenticatorData:new Uint8Array([2]).buffer,signature:new Uint8Array([3]).buffer,userHandle:null}}),configurable:true});
  });
  await signupPage.route(base+'/auth/**',async route=>{
    const path=new URL(route.request().url()).pathname;
    const body=route.request().postDataJSON();calls.push(path);
    if(path==='/auth/register/options'){assert.deepEqual(body,{});return route.fulfill({json:{ok:true,pendingId:'fixture',publicKey:{challenge:'AQ',user:{id:'AQ',name:id,displayName:id}}}})}
    if(path==='/auth/register/verify'){assert.equal(body.pendingId,'fixture');return route.fulfill({json:{ok:true,registrationPending:true,account_id:id,challengeId:'second',publicKey:{challenge:'AQ',allowCredentials:[{id:'AQ',type:'public-key'}]}}})}
    if(path==='/auth/login/verify'){assert.equal(body.challengeId,'second');assert.equal(await signupPage.locator('#finish').isVisible(),false);return route.fulfill({json:{ok:true,username:id}})}
    return route.fulfill({status:404,body:'{}'});
  });
  await signupPage.goto(base+'/signup.html');
  assert.equal(await signupPage.locator('input').count(),0);
  await signupPage.locator('#go').click();
  await signupPage.locator('#finish').waitFor({state:'visible'});
  assert.equal(await signupPage.locator('#accountId').textContent(),id);
  assert.deepEqual(calls,['/auth/register/options','/auth/register/verify','/auth/login/verify']);
  await signupPage.close();
  await authPage.close();
  console.log('Mobile and desktop UI checks passed; mocked fresh device proof, dashboard and logout passed');
}finally{if(browser)await browser.close();server.kill();}
