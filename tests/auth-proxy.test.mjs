import { test } from "node:test";import assert from "node:assert/strict";import {handleAuthProxy} from "../functions/auth/[[path]].js";
const O="https://msr4096.com",T="A".repeat(43),cookie="__Host-msr96_session="+T;
const response=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json"}});
const req=(path,{method="POST",origin=O,body={},headers={}}={})=>new Request(O+path,{method,headers:{"Content-Type":"application/json","Origin":origin,"Sec-Fetch-Site":"same-origin",...headers},...(method==="POST"?{body:JSON.stringify(body)}:{})});
test("same-origin proxy issues only HttpOnly Strict cookie after authentication and never exposes bearer",async()=>{
 const r=await handleAuthProxy(req("/auth/login/verify"),async(url,opt)=>{assert.equal(url,"https://msr-4096.sultanramzanrana.workers.dev/auth/login/verify");assert.equal(opt.headers.get("origin"),O);assert.equal(opt.redirect,"error");assert.equal(opt.headers.has("cookie"),false);return response({ok:true,session_token:T,expires_in:3600,username:"fixture"})});
 assert.equal(r.status,200);assert.equal((await r.json()).session_token,undefined);
 assert.match(r.headers.get("set-cookie"),/^__Host-msr96_session=A{43}; Max-Age=3600; Path=\/; Secure; HttpOnly; SameSite=Strict$/);assert.equal(r.headers.get("cache-control"),"private, no-store");
});
test("subsequent dashboard read forwards only cookie-derived session; profile response strips bearer",async()=>{
 const r=await handleAuthProxy(req("/auth/me",{method:"GET",headers:{Cookie:cookie}}),async(url,opt)=>{assert.equal(opt.headers.get("authorization"),"Bearer "+T);assert(!opt.headers.has("cookie"));return response({ok:true,session_token:T,username:"fixture"})});
 assert.equal(r.status,200);assert.equal((await r.json()).session_token,undefined);
});
test("no cross-origin navigation, client authorization, duplicate cookie, recovery bypass or arbitrary upstream",async()=>{
 for(const request of [req("/auth/login/verify",{origin:"https://evil.example"}),req("/auth/me",{method:"GET",headers:{Authorization:"Bearer "+T}}),req("/auth/me",{method:"GET",headers:{Cookie:cookie+"; "+cookie}}),req("/auth/recover"),req("/auth/login/options?upstream=https://evil.example")]){
  const r=await handleAuthProxy(request,()=>assert.fail("unexpected upstream call"));assert(r.status>=400)
 }
});
test("first code cannot silently hit old worker or create cookie; updated challenge has no token",async()=>{
 let calls=0;
 const old=await handleAuthProxy(req("/auth/first-signin"),async()=>{calls++;return response({ok:true})});
 assert.equal(calls,1);assert.equal(old.status,503);
 const fake=await handleAuthProxy(req("/auth/first-signin"),async(url)=>url.endsWith("/health")?response({ok:true,authBoundary:2}):response({ok:true,session_token:T,expires_in:3600}));
 assert.equal(fake.status,503);assert.equal(fake.headers.get("set-cookie"),null);
 const good=await handleAuthProxy(req("/auth/first-signin"),async(url)=>url.endsWith("/health")?response({ok:true,authBoundary:2}):response({ok:true,challengeId:"fixture",publicKey:{challenge:"fixture"},deviceProofRequired:true}));
 assert.equal(good.status,200);assert.equal(good.headers.get("set-cookie"),null);
});
test("logout invalidates cookie on confirmed or unconfirmed server logout",async()=>{
 for(const status of [200,503]){
  const r=await handleAuthProxy(req("/auth/logout",{headers:{Cookie:cookie}}),async(url,opt)=>{assert.equal(opt.headers.get("authorization"),"Bearer "+T);return response({ok:status===200},status)});
  assert.match(r.headers.get("set-cookie"),/Max-Age=0/);assert.equal(r.status,status);
 }
});

test("registration and enrollment verification do not mint browser sessions",async()=>{
 const r=await handleAuthProxy(req("/auth/register/verify"),async url=>url.endsWith("/health")?response({ok:true,authBoundary:2}):response({ok:true,registered:true,one_time_code:"fixture",recovery_phrase:"fixture"}));
 assert.equal(r.status,200);assert.equal(r.headers.get("set-cookie"),null);
 const v=await handleAuthProxy(req("/auth/login/verify"),async()=>response({ok:true,deviceVerified:true}));
 assert.equal(v.status,200);assert.equal(v.headers.get("set-cookie"),null);
});
