import assert from "node:assert/strict";
import worker,{RateLimiter} from "../worker/src/index.js";
import {transactionStorage} from "./transaction-storage.mjs";
const map=new Map(),dos=new Map(),env={MSR96_KV:{get:async k=>map.get(k)||null,put:async(k,v)=>map.set(k,v),delete:async k=>map.delete(k)},RATE_LIMITER:{idFromName:n=>n,get:n=>{if(!dos.has(n))dos.set(n,new RateLimiter({storage:transactionStorage()}));return {fetch:(u,o)=>dos.get(n).fetch(new Request(u,o))}}}};
const origin="https://msr4096.com";
const hash=async s=>Buffer.from(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))).toString("hex");
const token="A".repeat(43),h=await hash(token);
const old={username:"harnessuser",credentials:[{id:"old"}],sessionHashes:[h],codeHash:"old",recoveryHash:"old"};
map.set("user:harnessuser",JSON.stringify(old));map.set("session:"+h,JSON.stringify({username:"harnessuser",cred:"old",ua:await hash("harness"),exp:Date.now()+60000}));
async function call(path,body,overrides={}){const r=await worker.fetch(new Request("https://worker.test"+path,{method:"POST",headers:{"Content-Type":"application/json",Origin:origin,"User-Agent":"harness",...overrides},body:JSON.stringify(body)}),env);return {status:r.status,data:await r.json()}}
for(const phrase of ["amber-arrow-atlas","AMBER ARROW ATLAS","One-time code: MSR96-EXAMPLE | Recovery phrase: amber arrow atlas",""]){
 const r=await call("/auth/recover",{identifier:"harnessuser",recovery_phrase:phrase});
 assert.equal(r.status,403);assert(!r.data.session_token);assert.equal(map.get("user:harnessuser"),JSON.stringify(old));assert(map.has("session:"+h));
}
assert.equal((await call("/auth/recovery/options",{username:"harnessuser"})).status,403);
assert.equal((await call("/auth/register/options",{username:"harnessuser",email:"x@example.com",recovery_token:token})).status,403);
assert.equal((await call("/auth/login/verify",{recoveryPhrase:"phrase",challengeId:"a".repeat(32)})).status,403);
assert.equal((await call("/auth/devices/revoke",{id:"old"},{Authorization:"Bearer "+token})).status,403);
assert.equal(map.get("user:harnessuser"),JSON.stringify(old));
console.log("RECOVERY HARNESS: solo phrase, historical token, and session-only device removal all refused without changing existing credentials");
// A stale KV session cannot reappear after a successful logout.
const prior=map.get("session:"+h);
const logout=await call("/auth/logout",{}, {Authorization:"Bearer "+token});
assert.equal(logout.status,200);map.set("session:"+h,prior);
const stale=await worker.fetch(new Request("https://worker.test/auth/me",{headers:{Authorization:"Bearer "+token,"User-Agent":"harness"}}),env);
assert.equal(stale.status,401);
// No KV fallback even when a stale challenge exists and DO is unavailable.
const fallback=await worker.fetch(new Request("https://worker.test/auth/login/options",{method:"POST",headers:{"Content-Type":"application/json",Origin:origin},body:JSON.stringify({username:"harnessuser"})}),{MSR96_KV:env.MSR96_KV});
assert.equal(fallback.status,503);
console.log("Durable revocation defeats stale KV; unavailable security store rejects login");
