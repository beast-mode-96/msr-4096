import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
if(!globalThis.crypto) globalThis.crypto=webcrypto;
import worker, {RateLimiter} from '../worker/src/index.js';
const enc=new TextEncoder(), b64=b=>Buffer.from(b).toString('base64url');
const kv=new Map(), objects=new Map();
const env={MSR96_KV:{get:async k=>kv.get(k)||null,put:async(k,v)=>{kv.set(k,v)},delete:async k=>kv.delete(k)},RATE_LIMITER:{idFromName:k=>k,get:k=>{
  if(!objects.has(k)){const data=new Map();objects.set(k,new RateLimiter({storage:{get:async key=>data.get(key),put:async(key,v)=>{data.set(key,v)},delete:async key=>data.delete(key)}}))}
  return {fetch:(url,opts)=>objects.get(k).fetch(new Request(url,opts))}
}}};
const key=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
const jwk=await crypto.subtle.exportKey('jwk',key.publicKey);
const bytes=b=>{const x=Buffer.from(b,'base64url');return Buffer.concat([x.length<256?Buffer.from([0x58,x.length]):Buffer.from([0x59,x.length>>8,x.length&255]),x])};
const cose=Buffer.concat([Buffer.from([0xa4,1,3,3,0x39,1,0,0x20]),bytes(jwk.n),Buffer.from([0x21]),bytes(jwk.e)]);
const username='test-owner', id='synthetic-device';
const user={username,credentials:[{id,rp:'msr4096.com',cose:b64(cose),alg:-257,counter:0}]};
kv.set('user:'+username,JSON.stringify(user));
const origin='https://msr4096.com',ua='synthetic-browser';
async function call(path,{method='POST',body,token,from=origin,agent=ua,config=env}={}){
 const h={'Content-Type':'application/json','User-Agent':agent};if(from)h.Origin=from;if(token)h.Authorization='Bearer '+token;
 const r=await worker.fetch(new Request('https://auth.example'+path,{method,headers:h,body:method==='POST'?JSON.stringify(body||{}):undefined}),config);
 return {status:r.status,data:await r.json()};
}
const options=async (config=env)=>(await call('/auth/noor/options',{body:{username},config})).data;
async function assertion(o,{flags=5,clientOrigin=origin,bad=false}={}){
 const cd=enc.encode(JSON.stringify({type:'webauthn.get',challenge:o.publicKey.challenge,origin:clientOrigin,crossOrigin:false}));
 const ad=new Uint8Array(37);ad.set(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode('msr4096.com'))));ad[32]=flags;
 const msg=Buffer.concat([ad,Buffer.from(await crypto.subtle.digest('SHA-256',cd))]);
 const signature=new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key.privateKey,msg));if(bad)signature[0]^=1;
 return {challengeId:o.challengeId,credential:{id,response:{clientDataJSON:b64(cd),authenticatorData:b64(ad),signature:b64(signature)}}};
}
let n=0;function check(c,name){assert.ok(c,name);n++;console.log('PASS',name)}
check((await call('/auth/noor/options',{from:'https://evil.example',body:{username}})).status===403,'wrong browser origin denied');
check((await call('/auth/noor/options',{body:{username},config:{MSR96_KV:env.MSR96_KV}})).status===401,'challenge store fails closed');
let o=await options();check(o.ok&&o.publicKey.userVerification==='required','first-party device verification required');
let a=await assertion(o), r=await call('/auth/noor/verify',{body:a});
check(r.status===200&&/^noor_[A-Za-z0-9_-]{43}$/.test(r.data.token)&&!r.data.session_token,'valid signature yields scoped grant only');
const token=r.data.token;
check((await call('/auth/noor/verify',{body:a})).status===401,'assertion replay denied');
check((await call('/auth/noor/check',{method:'GET',token,from:''})).data.audience==='noor','grant verifies only for Noor');
check((await call('/auth/me',{method:'GET',token,from:''})).status===401,'Noor grant cannot open MSR account');
check((await call('/auth/noor/check',{method:'GET',token,agent:'wrong-agent',from:''})).status===401,'different user agent denied');
check((await call('/auth/noor/check',{method:'GET',token:'A'.repeat(43),from:''})).status===401,'general session shape denied');
o=await options();check((await call('/auth/noor/verify',{body:await assertion(o,{flags:13})})).status===401,'backup-eligible credential refused');
o=await options();check((await call('/auth/noor/verify',{body:await assertion(o,{flags:1})})).status===401,'missing user verification refused');
o=await options();check((await call('/auth/noor/verify',{body:await assertion(o,{bad:true})})).status===401,'bad signature denied');
o=await options();check((await call('/auth/noor/verify',{body:await assertion(o,{clientOrigin:'https://www.msr4096.com'})})).status===401,'wrong signed origin denied');
kv.set('user:'+username,JSON.stringify({...user,credentials:[]}));
check((await call('/auth/noor/check',{method:'GET',token,from:''})).status===401,'revoked device denied');
kv.set('user:'+username,JSON.stringify(user));
const grantKey=[...kv.keys()].find(k=>k.startsWith('noor-grant:'));
check(!!grantKey&&!grantKey.includes(token),'stored token hash only');
const grant=JSON.parse(kv.get(grantKey));kv.set(grantKey,JSON.stringify({...grant,exp:Date.now()-1}));
check((await call('/auth/noor/check',{method:'GET',token,from:''})).status===401,'expired grant denied');
console.log(n+' checks passed');

const {onRequest}=await import('../functions/_middleware.js');
for(const path of ['/noor-connect','/noor-connect.html']){
 const resp=await onRequest({request:new Request('https://msr4096.com'+path),next:async()=>new Response('<html>isolated</html>',{headers:{'content-type':'text/html','Cross-Origin-Opener-Policy':'same-origin-allow-popups'}})});
 check(resp.headers.get('Cross-Origin-Opener-Policy')==='unsafe-none'&&(await resp.text())==='<html>isolated</html>','popup route has isolated response and explicit opener policy: '+path);
}
