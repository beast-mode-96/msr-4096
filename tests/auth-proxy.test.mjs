import {test} from "node:test";import assert from "node:assert/strict";import {handleAuthProxy} from "../functions/auth/[[path]].js";
const O="https://msr4096.com",T="A".repeat(43),cookie="__Host-msr96_session="+T,account="msr-"+"a".repeat(32);
const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json"}});
const req=(path,{method="POST",origin=O,body={},headers={}}={})=>new Request(O+path,{method,headers:{"Content-Type":"application/json",Origin:origin,"Sec-Fetch-Site":"same-origin",...headers},...(method==="POST"?{body:JSON.stringify(body)}:{})});
const proof={challengeId:"fixture",credential:{id:"AQ",type:"public-key",response:{clientDataJSON:"AQ",authenticatorData:"AQ",signature:"AQ"}}};
const creation={pendingId:"fixture",credential:{id:"AQ",type:"public-key",response:{clientDataJSON:"AQ",attestationObject:"AQ"}}};
const healthy=fn=>async(url,opt)=>url.endsWith("/health")?response({ok:true,authBoundary:3}):fn(url,opt);
test("fresh authenticated result sets only HttpOnly cookie and projects minimal profile",async()=>{
 const r=await handleAuthProxy(req("/auth/login/verify",{body:proof}),healthy((url,opt)=>{assert.equal(url,"https://msr-4096.sultanramzanrana.workers.dev/auth/login/verify");assert.equal(opt.headers.get("origin"),O);assert.equal(opt.redirect,"error");assert.equal(opt.headers.has("cookie"),false);return response({ok:true,session_token:T,expires_in:3600,username:account,name:"Fixture",phone:"Fixture",email:"Fixture",profile:{email:"Fixture"}})}));
 assert.equal(r.status,200);const j=await r.json();assert.equal(j.session_token,undefined);assert.equal(j.email,undefined);assert.equal(j.name,undefined);assert.equal(j.phone,undefined);assert.equal(j.profile,undefined);
 assert.match(r.headers.get("set-cookie"),/^__Host-msr96_session=A{43}; Max-Age=3600; Path=\/; Secure; HttpOnly; SameSite=Strict$/);
});
test("dashboard forwards only cookie-derived credential, strips historical PII",async()=>{
 const r=await handleAuthProxy(req("/auth/me",{method:"GET",headers:{Cookie:cookie}}),healthy((url,opt)=>{assert.equal(opt.headers.get("authorization"),"Bearer "+T);assert(!opt.headers.has("cookie"));return response({ok:true,session_token:T,username:account,email:"fixture"})}));
 assert.equal(r.status,200);const j=await r.json();assert.equal(j.session_token,undefined);assert.equal(j.email,undefined);
});
test("blocked routes and client personal fields never reach upstream",async()=>{
 for(const request of [req("/auth/login/verify",{origin:"https://evil.example",body:proof}),req("/auth/me",{method:"GET",headers:{Authorization:"Bearer "+T}}),req("/auth/me",{method:"GET",headers:{Cookie:cookie+"; "+cookie}}),req("/auth/recover"),req("/auth/first-signin"),req("/auth/login/options?upstream=https://evil.example"),req("/auth/register/options",{body:{email:"synthetic@example.test"}}),req("/auth/register/verify",{body:{...creation,name:"fixture"}}),req("/auth/login/options",{body:{identifier:"fixture"}}),req("/auth/login/verify",{body:{...proof,code:"fixture"}}),req("/auth/register/verify",{body:{...creation,credential:{...creation.credential,response:{...creation.credential.response,email:"fixture"}}}})]){
  const r=await handleAuthProxy(request,()=>assert.fail("Unexpected upstream call"));assert(r.status>=400);
 }
});
test("older Worker refused before auth operations",async()=>{
 for(const request of [req("/auth/register/options"),req("/auth/register/verify",{body:creation}),req("/auth/login/options",{body:{username:account}}),req("/auth/login/verify",{body:proof}),req("/auth/me",{method:"GET",headers:{Cookie:cookie}})]){
 let n=0;const r=await handleAuthProxy(request,async url=>{n++;assert(url.endsWith("/health"));return response({ok:true,authBoundary:2})});assert.equal(r.status,503);assert.equal(n,1);assert.equal(r.headers.get("set-cookie"),null);
 }
});
test("logout clears cookie on success or unconfirmed server logout",async()=>{
 for(const status of [200,503]){const r=await handleAuthProxy(req("/auth/logout",{headers:{Cookie:cookie}}),async(url,opt)=>{assert.equal(opt.headers.get("authorization"),"Bearer "+T);return response({ok:status===200},status)});assert.match(r.headers.get("set-cookie"),/Max-Age=0/);assert.equal(r.status,status)}
});
test("registration never mints session; legacy response refused",async()=>{
 const r=await handleAuthProxy(req("/auth/register/verify",{body:creation}),healthy(()=>response({ok:true,registrationPending:true,account_id:account,challengeId:"fixture",publicKey:{challenge:"AQ"},one_time_code:"legacy",recovery_phrase:"legacy"})));
 assert.equal(r.status,200);assert.equal(r.headers.get("set-cookie"),null);const d=await r.json();assert.equal(d.one_time_code,undefined);assert.equal(d.recovery_phrase,undefined);
 const bad=await handleAuthProxy(req("/auth/register/verify",{body:creation}),healthy(()=>response({ok:true,registered:true,session_token:T,one_time_code:"legacy"})));assert.equal(bad.status,503);
 const v=await handleAuthProxy(req("/auth/login/verify",{body:proof}),healthy(()=>response({ok:true,deviceVerified:true})));assert.equal(v.status,200);assert.equal(v.headers.get("set-cookie"),null);
});
