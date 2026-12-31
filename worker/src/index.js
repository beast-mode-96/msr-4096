// MSR 4096 secure auth worker. KV: MSR96_KV. Dual-domain RPs: msr-4096.pages.dev (legacy) + msr4096.com. Spec v2: device-bound, 1h rotating bound sessions, audit, rate limits.
// Allowed browser origins mapped to their WebAuthn RP ID. www shares the apex RP. No other origin is trusted.
const ORIGIN_RP={'https://msr-4096.pages.dev':'msr-4096.pages.dev','https://msr4096.com':'msr4096.com','https://www.msr4096.com':'msr4096.com'};
const LEGACY_RP='msr-4096.pages.dev';
const rpForOrigin=o=>Object.hasOwn(ORIGIN_RP,o)?ORIGIN_RP[o]:null;
// Credentials stored before dual-domain support have no rp field; they were created under the legacy RP only.
const credRp=c=>(c&&c.rp)||LEGACY_RP;
const TIERS={free:{priceUsd:0,billing:'free',people:1,deviceLimit:1}};
const enc=new TextEncoder(),dec=new TextDecoder();
const b64u=b=>{let s='';new Uint8Array(b).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const ub64=s=>{s=String(s||'').replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s),a=new Uint8Array(b.length);for(let i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a};
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const sha=async d=>new Uint8Array(await crypto.subtle.digest('SHA-256',typeof d==='string'?enc.encode(d):d));
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const hashHex=async s=>hex(await sha(s));
const eq=(a,b)=>{a=new Uint8Array(a);b=new Uint8Array(b);if(a.length!==b.length)return false;let v=0;for(let i=0;i<a.length;i++)v|=a[i]^b[i];return v===0};
// CORS: echo the request Origin only when it is allowlisted. A missing/disallowed origin gets the legacy
// pages.dev value, so a disallowed site is never echoed and its browser still blocks reading the response.
function jsonRes(o,st=200,req){const origin=req&&req.headers?req.headers.get('origin'):null;const acao=origin&&ORIGIN_RP[origin]?origin:'https://msr-4096.pages.dev';return new Response(JSON.stringify(o),{status:st,headers:{'Content-Type':'application/json','Access-Control-Allow-Origin':acao,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type,Authorization','Vary':'Origin','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}})}
const db=env=>{if(!env||!env.MSR96_KV)throw new Error('MSR96_KV missing: fail closed');return env.MSR96_KV};
async function get(env,k){const v=await db(env).get(k);return v?JSON.parse(v):null}
async function put(env,k,v,ttl){await db(env).put(k,JSON.stringify(v),ttl?{expirationTtl:ttl}:undefined)}
async function audit(env,u,e){try{const k='audit:'+u,a=(await get(env,k))||[];for(const x of(Array.isArray(e)?e:[e]))a.push({e:x,t:new Date().toISOString()});await put(env,k,a.slice(-100))}catch(_){}}
async function recHash(phrase,salt){salt=salt||b64u(rnd(16));const k=await crypto.subtle.importKey('raw',enc.encode(phrase),'PBKDF2',false,['deriveBits']);const b=await crypto.subtle.deriveBits({name:'PBKDF2',salt:ub64(salt),iterations:100000,hash:'SHA-256'},k,256);return salt+':'+b64u(new Uint8Array(b))}
function cbor(buf){let o=0;const u=new Uint8Array(buf);function rd(){const ib=u[o++],mt=ib>>5,ai=ib&31;let n=ai;if(ai===24)n=u[o++];else if(ai===25){n=(u[o]<<8)|u[o+1];o+=2}else if(ai===26){n=((u[o]<<24)|(u[o+1]<<16)|(u[o+2]<<8)|u[o+3])>>>0;o+=4}else if(ai===27){n=Number((BigInt(u[o])<<56n)|(BigInt(u[o+1])<<48n)|(BigInt(u[o+2])<<40n)|(BigInt(u[o+3])<<32n)|(BigInt(u[o+4])<<24n)|(BigInt(u[o+5])<<16n)|(BigInt(u[o+6])<<8n)|BigInt(u[o+7]));o+=8}else if(ai>27)throw new Error('cbor');if(mt===0)return n;if(mt===1)return -1-n;if(mt===2){const v=u.slice(o,o+n);o+=n;return v}if(mt===3){const v=dec.decode(u.slice(o,o+n));o+=n;return v}if(mt===4){const a=[];for(let i=0;i<n;i++)a.push(rd());return a}if(mt===5){const m=new Map();for(let i=0;i<n;i++){const k=rd();m.set(k,rd())}return m}if(mt===7){if(ai===20)return false;if(ai===21)return true;if(ai===22)return null}throw new Error('cbor mt '+mt)}return rd()}
async function verifyClient(cdBuf,challenge,type){const cd=JSON.parse(dec.decode(cdBuf));if(cd.type!==type||cd.crossOrigin===true)throw new Error('type or cross-origin');if(cd.challenge!==challenge)throw new Error('challenge');const rp=rpForOrigin(cd.origin);if(!rp)throw new Error('origin');return rp}
async function checkAuthData(ad,rp){if(ad.length<37)throw new Error('authdata');const rpHash=await sha(rp||LEGACY_RP);if(!eq(ad.slice(0,32),rpHash))throw new Error('rpid');const flags=ad[32];if(!(flags&1))throw new Error('user presence required');if(!(flags&4))throw new Error('user verification required');const counter=((ad[33]<<24)|(ad[34]<<16)|(ad[35]<<8)|ad[36])>>>0;return{flags,counter,synced:!!(flags&8)}}
async function importKey(cose){const kty=cose.get(1),alg=cose.get(3);if(kty===2&&alg===-7){return crypto.subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:b64u(cose.get(-2)),y:b64u(cose.get(-3))},{name:'ECDSA',namedCurve:'P-256'},false,['verify'])}if(kty===3&&alg===-257){return crypto.subtle.importKey('jwk',{kty:'RSA',n:b64u(cose.get(-1)),e:b64u(cose.get(-2))},{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify'])}throw new Error('unsupported key alg '+alg)}
function derToRaw(sig){let o=0;if(sig[o++]!==0x30)throw new Error('sig');o++;if(sig[o++]!==2)throw new Error('sig');let l=sig[o++];let r=sig.slice(o,o+l);o+=l;if(sig[o++]!==2)throw new Error('sig');l=sig[o++];let s=sig.slice(o,o+l);const pad=x=>{x=x.slice(-32);const a=new Uint8Array(32);a.set(x,32-x.length);return a};const out=new Uint8Array(64);out.set(pad(r),0);out.set(pad(s),32);return out}
async function verifySig(key,alg,sig,data){if(alg===-7)return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,derToRaw(sig),data);return crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,sig,data)}
async function makeSession(env,user,req,cred,events){const token=b64u(rnd(32)),h=await hashHex(token);await put(env,'session:'+h,{username:user.username,cred:cred||null,ua:await hashHex(req.headers.get('user-agent')||''),exp:Date.now()+36e5},3600);user.sessionHashes=[...(user.sessionHashes||[]),h].slice(-10);await put(env,'user:'+user.username,user);await audit(env,user.username,[...(events||[]),'session_created']);return token}
function pubUser(u,token){return{ok:true,session_token:token,expires_in:3600,profile:{username:u.username,email:u.email,name:u.name},username:u.username,email:u.email,name:u.name,phone:u.phone||'',tier:u.tier||'free',devices_registered:(u.credentials||[]).length,created_at:u.created||null,credential_methods:(u.credentials||[]).map(c=>c.method||'passkey'),passkey_registered:(u.credentials||[]).length>0}}
const WORDS=['amber','arrow','atlas','breeze','cinder','cobalt','comet','copper','delta','ember','falcon','forest','garnet','harbor','indigo','juniper','karma','lagoon','lunar','marble','nebula','onyx','orbit','pepper','quartz','raven','saffron','tundra','velvet','willow','zephyr','zinc'];
function recoveryPhrase(){return[...rnd(26)].map(b=>WORDS[b%WORDS.length]).join('-')}
// Durable Object transactions are authoritative for all challenge/rate claims.
// No eventually-consistent KV fallback. Unavailable storage is a refusal.
export class RateLimiter {
 constructor(state){this.state=state}
 async fetch(req){
  const b=await req.json().catch(()=>null);
  if(!b||typeof b.key!=="string"||!b.key||b.key.length>256||typeof this.state.storage.transaction!=="function")return jsonRes({ok:false},503);
  const key=b.key;
  try {
   return await this.state.storage.transaction(async txn=>{
    const now=Date.now();
    if(b.action==="chPut"){if(await txn.get(key))return jsonRes({ok:false},409);await txn.put(key,{v:b.value,exp:now+300000});return jsonRes({ok:true})}
    if(b.action==="chTake"){const r=await txn.get(key);await txn.delete(key);return jsonRes({ok:true,value:r&&r.exp>now?r.v:null})}
    if(b.action==="revoked"){const r=await txn.get(key);return jsonRes({ok:true,revoked:!!r&&r.exp>now})}
    if(b.action==="revoke"){if(!Number.isSafeInteger(b.exp)||b.exp<=now||b.exp>now+3600000)return jsonRes({ok:false},400);await txn.put(key,{exp:b.exp});return jsonRes({ok:true})}
    if(b.action==="claim"){
     if(await txn.get(key))return jsonRes({ok:false},409);
     await txn.put(key,{claimed:true});return jsonRes({ok:true})
    }
    if(!Number.isSafeInteger(b.limit)||b.limit<1||b.limit>1000||!Number.isSafeInteger(b.windowMs)||b.windowMs<1000||b.windowMs>86400000)return jsonRes({ok:false},400);
    let rec=await txn.get(key);if(!rec||rec.exp<=now)rec={n:0,exp:now+b.windowMs};
    rec.n++;await txn.put(key,rec);return jsonRes({ok:true,n:rec.n,limited:rec.n>b.limit,retryAfter:Math.max(0,Math.ceil((rec.exp-now)/1000))})
   });
  } catch {return jsonRes({ok:false},503)}
 }
}
async function storageCall(env,name,body){
 if(!env.RATE_LIMITER)throw Error("Security store unavailable");
 const stub=env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName(name));
 const r=await stub.fetch("https://rl/internal",{method:"POST",body:JSON.stringify(body)});
 if(!r.ok)throw Error("Security store refused");
 const data=await r.json();if(data?.ok!==true)throw Error("Security store refused");return data
}
async function rlHit(env,key,limit,windowMs){const r=await storageCall(env,key,{key,limit,windowMs});if(typeof r.limited!=="boolean")throw Error("Security store refused");return r}
const ID=/^[A-Za-z0-9_-]{32}$/;
async function chStore(env,prefix,id,value){if(!ID.test(id))throw Error("Invalid challenge");await storageCall(env,"ch:"+prefix+id,{key:"ch",action:"chPut",value})}
async function chTake(env,prefix,id){if(typeof id!=="string"||!ID.test(id))return null;return (await storageCall(env,"ch:"+prefix+id,{key:"ch",action:"chTake"})).value}
async function claimOnce(env,name){try{await storageCall(env,name,{key:"claim",action:"claim"});return true}catch{return false}}
async function requestBody(req){
 if(req.headers.get("content-type")?.split(";")[0].trim().toLowerCase()!=="application/json")throw Error("Invalid request body");
 const declared=req.headers.get("content-length");if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>65536))throw Error("Request too large");
 const reader=req.body?.getReader();if(!reader)throw Error("Invalid request body");const parts=[];let total=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>65536){void reader.cancel().catch(()=>{});throw Error("Request too large")}parts.push(value)}}finally{reader.releaseLock()}
 const bytes=new Uint8Array(total);let off=0;for(const part of parts){bytes.set(part,off);off+=part.byteLength}
 const val=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));if(!val||typeof val!=="object"||Array.isArray(val))throw Error("Invalid request body");return val
}
/* Noor product grant: separate credential proof, audience and lifetime.
   Challenges live only in the existing Durable Object (no KV fallback). */
const NOOR_ORIGIN='https://msr4096.com', NOOR_RP='msr4096.com', NOOR_TTL=300;
const noorToken=/^noor_[A-Za-z0-9_-]{43}$/;
async function noorChallenge(env,id,action,value){
  if(!ID.test(id))throw Error("Invalid challenge");
  return (await storageCall(env,"noor:"+id,{key:"noor",action,value})).value;
}
async function handleNoor(req,env,url,body,json){
  const action=url.pathname.slice('/auth/noor/'.length);
  if(action==='check'||action==='logout'){
    if((action==='check'&&req.method!=='GET')||(action==='logout'&&req.method!=='POST'))return json({ok:false},405);
    const tok=(req.headers.get('authorization')||'').replace(/^Bearer /,'');
    if(!noorToken.test(tok))return json({ok:false},401);
    const k='noor-grant:'+await hashHex(tok),grant=await get(env,k);
    if(!grant||grant.exp<=Date.now()||grant.aud!=='noor'||grant.ua!==await hashHex(req.headers.get('user-agent')||''))return json({ok:false},401);
    const user=await get(env,'user:'+grant.username);
    if(!user||!(user.credentials||[]).some(c=>c.id===grant.cred&&credRp(c)===NOOR_RP))return json({ok:false},401);
    if(action==='logout'){await db(env).delete(k);return json({ok:true})}
    return json({ok:true,audience:'noor',username:grant.username,expires_at:grant.exp});
  }
  if(req.method!=='POST'||req.headers.get('origin')!==NOOR_ORIGIN)return json({ok:false},403);
  if(action==='options'){
    const username=String(body.username||'').trim().toLowerCase();
    if(!/^[a-z0-9_.-]{1,80}$/.test(username))return json({ok:false,error:'Sign-in unavailable'},401);
    const user=await get(env,'user:'+username);
    const creds=(user?.credentials||[]).filter(c=>credRp(c)===NOOR_RP);
    if(!creds.length)return json({ok:false,error:'Sign-in unavailable'},401);
    const challenge=b64u(rnd(32)),id=b64u(rnd(24));
    await noorChallenge(env,id,'chPut',{username,challenge,exp:Date.now()+120000});
    return json({ok:true,challengeId:id,publicKey:{challenge,rpId:NOOR_RP,allowCredentials:creds.map(c=>({type:'public-key',id:c.id})),timeout:60000,userVerification:'required'}});
  }
  if(action!=='verify')return json({ok:false},404);
  if(!/^[A-Za-z0-9_-]{32}$/.test(body.challengeId||''))return json({ok:false},401);
  const ch=await noorChallenge(env,body.challengeId,'chTake');
  if(!ch||ch.exp<=Date.now())return json({ok:false},401);
  const user=await get(env,'user:'+ch.username);
  const stored=(user?.credentials||[]).find(c=>c.id===body.credential?.id&&credRp(c)===NOOR_RP);
  if(!stored)return json({ok:false},401);
  const r=body.credential?.response||{};
  const cd=ub64(r.clientDataJSON),ad=ub64(r.authenticatorData),sig=ub64(r.signature);
  const client=JSON.parse(dec.decode(cd));
  if(client.crossOrigin===true||client.origin!==NOOR_ORIGIN||await verifyClient(cd,ch.challenge,'webauthn.get')!==NOOR_RP)return json({ok:false},401);
  const {flags,counter}=await checkAuthData(ad,NOOR_RP);
  if(flags&24)return json({ok:false,error:'Use a device-bound credential'},401);
  if(counter&&stored.counter&&counter<=stored.counter)return json({ok:false},401);
  const key=await importKey(cbor(ub64(stored.cose)));
  const signed=new Uint8Array(ad.length+32);signed.set(ad);signed.set(await sha(cd),ad.length);
  if(!await verifySig(key,stored.alg,sig,signed))return json({ok:false},401);
  // Avoid whole-user-record writes from this product flow; the one-time
  // challenge prevents reuse of the assertion, even for zero-counter devices.
  const token='noor_'+b64u(rnd(32)),exp=Date.now()+NOOR_TTL*1000;
  await put(env,'noor-grant:'+await hashHex(token),{username:ch.username,cred:stored.id,aud:'noor',ua:await hashHex(req.headers.get('user-agent')||''),exp},NOOR_TTL);
  await audit(env,ch.username,'noor_grant_issued');
  return json({ok:true,token,expires_at:exp});
}

export default{async fetch(req,env){const url=new URL(req.url);const json=(o,st)=>jsonRes(o,st,req);const reqRp=rpForOrigin(req.headers.get('origin')||'')||LEGACY_RP;try{
if(req.method==='OPTIONS')return json({ok:true});
if(url.pathname==='/health')return json({ok:true,service:'MSR 4096 secure auth',authBoundary:2}); if(url.pathname==='/auth/logout'&&req.method==='POST'){const auth=req.headers.get('authorization')||'';const tok=auth.startsWith('Bearer ')?auth.slice(7):'';if(tok){const h=await hashHex(tok);try{await storageCall(env,'session-revoke:'+h,{key:'revoke',action:'revoke',exp:Date.now()+3600000})}catch{return json({ok:false,error:'Logout unavailable'},503)}const sess=await get(env,'session:'+h);await db(env).delete('session:'+h);if(sess&&sess.username)await audit(env,sess.username,'logout');}return json({ok:true,signed_out:true});}
if(url.pathname==='/tiers'||url.pathname==='/pricing')return json({ok:true,tiers:TIERS});
if(url.pathname==='/check-username'){const u=(url.searchParams.get('username')||'').toLowerCase();const ex=u?await get(env,'user:'+u):null;const reserved=['admin','msr4096','msr-4096','support','root'].includes(u);return json({ok:true,available:!ex&&!reserved,username:u})}
// API protection: per-IP rate limit on auth paths
if(url.pathname.startsWith('/auth/')){const ip=req.headers.get('cf-connecting-ip')||'unknown';try{const ipRl=await rlHit(env,'iprl:'+await hashHex(ip),120,60000);if(ipRl.limited)return json({ok:false,error:'rate limited'},429)}catch{return json({ok:false,error:'Security store unavailable'},503)}}
// Recovery is not a password reset. Until the authoritative recovery
// ceremony is connected, never revoke devices or grant a session on a phrase.
if(url.pathname==="/auth/recover"||url.pathname==="/auth/recovery/options")return json({ok:false,error:"Independent recovery approvals required. Use a trusted device or the documented custodian recovery process."},403);
let body={};
if(req.method==="POST"){try{body=await requestBody(req)}catch(e){return json({ok:false,error:"Invalid or oversized JSON request"},String(e.message).includes("large")?413:400)}}
if(body.tier!==undefined&&body.tier!=="free")return json({ok:false,error:"paid tiers are not activated online yet"},403);
if(req.method==="POST"&&!rpForOrigin(req.headers.get("origin")||"")&&!url.pathname.startsWith("/auth/noor/"))return json({ok:false,error:"Origin refused"},403);
if(url.pathname.startsWith('/auth/noor/')){try{return await handleNoor(req,env,url,body,json)}catch{return json({ok:false,error:'Noor sign-in unavailable'},401)}}
if(url.pathname==='/auth/register/options'&&req.method==='POST'){
let username=String(body.username||'').trim().toLowerCase(),email=String(body.email||'').trim().toLowerCase(),name=String(body.name||'').trim();
if(!/^[a-z0-9_.-]{3,32}$/.test(username)||!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))return json({ok:false,error:'invalid username or email'},400);
if(body.recovery_token)return json({ok:false,error:'Independent recovery approvals required'},403);
let existingUser=await get(env,'user:'+username);if(existingUser)return json({ok:false,error:'username already registered, please sign in'},409);
const challenge=b64u(rnd(32)),pendingId=b64u(rnd(24)),userId=b64u(rnd(16));
await chStore(env,'pending:',pendingId,{username,email,name,phone:String(body.phone||'').replace(/[^0-9+]/g,''),challenge,userId,rp:reqRp,origin:req.headers.get('origin'),exp:Date.now()+3e5});
return json({ok:true,pendingId,publicKey:{challenge,rp:{id:reqRp,name:'MSR 4096'},user:{id:userId,name:username,displayName:name||username},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],timeout:60000,attestation:'none',authenticatorSelection:{authenticatorAttachment:body.method==='nfc'?'cross-platform':'platform',residentKey:'discouraged',requireResidentKey:false,userVerification:'required'},excludeCredentials:[]}})}
if(url.pathname==='/auth/register/verify'&&req.method==='POST'){
const pend=await chTake(env,'pending:',body.pendingId);if(!pend||pend.exp<Date.now()||pend.recovery||pend.origin!==req.headers.get('origin'))return json({ok:false,error:'registration challenge expired, start again'},400);
/*pending consumed by chTake*/
const cred=body.credential||{},resp=cred.response||{};
const cdBuf=ub64(resp.clientDataJSON),attBuf=ub64(resp.attestationObject);
const rp=await verifyClient(cdBuf,pend.challenge,'webauthn.create');if(pend.rp!==rp||JSON.parse(dec.decode(cdBuf)).origin!==pend.origin)throw new Error('origin');
const att=cbor(attBuf);if(att.get('fmt')!=='none')return json({ok:false,error:'attestation format not supported'},400);
const ad=att.get('authData');const{flags,synced}=await checkAuthData(ad,rp);if(flags&24)return json({ok:false,error:'Device-bound credential required; synced credentials are not accepted for new enrolment'},403);if(!(flags&64))return json({ok:false,error:'no attested credential data'},400);
let o=37+16;const idLen=(ad[o]<<8)|ad[o+1];o+=2;const credId=ad.slice(o,o+idLen);o+=idLen;
if(b64u(credId)!==cred.id)return json({ok:false,error:'credential id mismatch'},400);
const cose=cbor(ad.slice(o));await importKey(cose);if(await get(env,'user:'+pend.username)||!await claimOnce(env,"register:"+await hashHex(pend.username)))return json({ok:false,error:'Account registration already claimed'},409);
const phrase=recoveryPhrase();
const code='MSR96-'+hex(rnd(8)).toUpperCase();const user={username:pend.username,email:pend.email,name:pend.name,phone:pend.phone||'',codeHash:await recHash(code),codeExp:Date.now()+864e5,tier:'free',created:Date.now(),recoveryHash:await recHash(phrase),credentials:[{id:cred.id,cose:b64u(ad.slice(o)),alg:cose.get(3),counter:0,method:body.method||'passkey',rp,synced:!!synced,securityTier:synced?'synced-warning':'device-bound'}],sessionHashes:[]};
await put(env,'email:'+user.email,user.username);if(user.phone)await put(env,'phone:'+user.phone,user.username);
await put(env,'user:'+user.username,user);await audit(env,user.username,'registered');
return json({ok:true,registered:true,username:user.username,recovery_phrase:phrase,one_time_code:code,security_tier:'device-bound-credential-pending-proof'})}
if(url.pathname==='/auth/login/options'&&req.method==='POST'){
let username=String(body.username||body.identifier||'').trim().toLowerCase();let user=await get(env,'user:'+username);if(!user){const idx=await get(env,(username.includes('@')?'email:':'phone:')+username.replace(/[^0-9+@.a-z_-]/g,''));if(idx){username=idx;user=await get(env,'user:'+username)}}
if(!user){try{const l3=await db(env).list({prefix:'user:'});for(const k3 of l3.keys){if(k3.name.slice(5).toLowerCase()===username){user=await get(env,k3.name);break}}}catch(e){}}if(!user)return json({ok:false,error:'account not found, please register again'},404);
const challenge=b64u(rnd(32)),challengeId=b64u(rnd(24));
await chStore(env,'challenge:',challengeId,{username,challenge,rp:reqRp,origin:req.headers.get('origin'),enrollmentCheck:body.enrollmentCheck===true,exp:Date.now()+3e5});
return json({ok:true,challengeId,publicKey:{challenge,rpId:reqRp,allowCredentials:(user.credentials||[]).filter(c=>credRp(c)===reqRp).map(c=>({type:'public-key',id:c.id})),timeout:60000,userVerification:'required'}})}
if(url.pathname==='/auth/first-signin'&&req.method==='POST'){
let id=String(body.username||body.identifier||'').trim().toLowerCase();let user=await get(env,'user:'+id);if(!user){const idx=await get(env,(id.includes('@')?'email:':'phone:')+id.replace(/[^0-9+@.a-z_-]/g,''));if(idx)user=await get(env,'user:'+idx)}
if(!user)return json({ok:false,error:'Sign-in unavailable'},401);
try{if((await rlHit(env,'first-code-rate:'+await hashHex(user.username),5,3600000)).limited)return json({ok:false,error:'Too many code attempts'},429)}catch{return json({ok:false,error:'Security store unavailable'},503)}
const rawCode=String(body.code||'');const codeMatch=rawCode.match(/MSR96-[A-Za-z0-9]+/i);const code=codeMatch?('MSR96-'+codeMatch[0].slice(6).toUpperCase()):rawCode.trim();
if(!user.codeHash||!user.codeExp||user.codeExp<Date.now())return json({ok:false,error:'one-time code expired or already used. Use Return sign in with device + fingerprint.'},401);
let ok=false;try{ok=(await recHash(code,String(user.codeHash).split(':')[0]))===user.codeHash}catch(_){}
if(!ok){await audit(env,user.username,'first_signin_code_failed');return json({ok:false,error:'wrong one-time code. Check the code shown at signup and try again.'},401)}
const firstCreds=(user.credentials||[]).filter(c=>credRp(c)===reqRp&&c.synced!==true);
if(!firstCreds.length)return json({ok:false,error:"A trusted device-bound credential is required"},403);
const challenge=b64u(rnd(32)),challengeId=b64u(rnd(24));
// Code validation is only challenge issuance. It cannot issue a master session.
await chStore(env,'challenge:',challengeId,{username:user.username,challenge,rp:reqRp,origin:req.headers.get('origin'),firstCodeHash:await hashHex(user.codeHash),exp:Math.min(Date.now()+120000,user.codeExp)});
return json({ok:true,challengeId,deviceProofRequired:true,publicKey:{challenge,rpId:reqRp,allowCredentials:firstCreds.map(c=>({type:'public-key',id:c.id})),timeout:60000,userVerification:'required'}})}
if(url.pathname==='/auth/login/verify'&&req.method==='POST'){
if(body.recoveryPhrase||body.recovery_phrase)return json({ok:false,error:"Independent recovery approvals required"},403);
const ch=await chTake(env,'challenge:',body.challengeId);
if(!ch||ch.exp<=Date.now()||ch.origin!==req.headers.get('origin'))return json({ok:false,error:'login challenge expired or replayed, start again'},400);
const user=await get(env,'user:'+ch.username);if(!user)return json({ok:false,error:'account not found'},404);
const cred=body.credential||{},resp=cred.response||{};
const stored=(user.credentials||[]).find(c=>c.id===cred.id);
if(!stored){await audit(env,user.username,'login_fake_credential_rejected');return json({ok:false,error:'credential not registered for this account'},401)}
const cdBuf=ub64(resp.clientDataJSON),ad=ub64(resp.authenticatorData),sig=ub64(resp.signature);
const rp=await verifyClient(cdBuf,ch.challenge,'webauthn.get');if(rp!==(ch.rp||LEGACY_RP)||credRp(stored)!==rp)return json({ok:false,error:'credential not registered for this account'},401);
const{counter,flags}=await checkAuthData(ad,rp);
if(JSON.parse(dec.decode(cdBuf)).origin!==ch.origin)return json({ok:false,error:'origin mismatch'},401);
if(ch.firstCodeHash&&(flags&24||stored.synced===true))return json({ok:false,error:'Device-bound credential required'},403);
if(counter&&stored.counter&&counter<=stored.counter)return json({ok:false,error:'authenticator counter replay detected'},401);
const key=await importKey(cbor(ub64(stored.cose)));
const signed=new Uint8Array(ad.length+32);signed.set(ad,0);signed.set(await sha(cdBuf),ad.length);
if(!await verifySig(key,stored.alg,sig,signed)){await audit(env,user.username,'login_bad_signature_rejected');return json({ok:false,error:'signature verification failed'},401)}
if(ch.firstCodeHash){if(!user.codeHash||user.codeExp<=Date.now()||await hashHex(user.codeHash)!==ch.firstCodeHash||!await claimOnce(env,'first-code:'+await hashHex(user.username+'|'+ch.firstCodeHash)))return json({ok:false,error:'First code expired or already used'},401);user.codeHash=null;user.codeExp=null;}
stored.counter=counter;
if(ch.enrollmentCheck===true){if(flags&24||stored.synced===true)return json({ok:false,error:'Device-bound credential required'},403);await put(env,'user:'+user.username,user);return json({ok:true,deviceVerified:true})}
const token=await makeSession(env,user,req,cred.id,[ch.firstCodeHash?'first_signin_device_verified':'login']);
return json(pubUser(user,token))}
if(['/auth/me','/auth/refresh','/auth/audit','/auth/devices','/auth/devices/revoke'].includes(url.pathname)){
if((['/auth/me','/auth/audit','/auth/devices'].includes(url.pathname)&&req.method!=='GET')||(['/auth/refresh','/auth/devices/revoke'].includes(url.pathname)&&req.method!=='POST'))return json({ok:false},405);
const tok=(req.headers.get('authorization')||'').replace(/^Bearer\s+/i,'');
const sess=tok?await get(env,'session:'+await hashHex(tok)):null;
if(!sess||sess.exp<=Date.now()||!sess.cred)return json({ok:false,error:'session expired, sign in again'},401);
try{if((await storageCall(env,'session-revoke:'+await hashHex(tok),{key:'revoke',action:'revoked'})).revoked!==false)return json({ok:false,error:'Session revoked'},401)}catch{return json({ok:false,error:'Security store unavailable'},503)}
if(sess.ua&&sess.ua!==await hashHex(req.headers.get('user-agent')||'')){await audit(env,sess.username,'session_binding_mismatch');return json({ok:false,error:'session binding mismatch'},401)}
const user=await get(env,'user:'+sess.username);if(!user||!(user.credentials||[]).some(c=>c.id===sess.cred)||!(user.sessionHashes||[]).includes(await hashHex(tok)))return json({ok:false,error:'session or device revoked'},401);
if(url.pathname==='/auth/devices')return json({ok:true,devices:(user.credentials||[]).map(c=>({id:c.id,method:c.method,counter:c.counter}))});
if(url.pathname==='/auth/devices/revoke')return json({ok:false,error:'Fresh device-bound revocation approval required'},403);
if(url.pathname==='/auth/audit')return json({ok:true,audit:(await get(env,'audit:'+user.username))||[]});
if(url.pathname==='/auth/refresh'){if(req.method!=='POST')return json({ok:false},405);const h=await hashHex(tok);if(!await claimOnce(env,'refresh:'+h))return json({ok:false,error:'Session already rotated'},401);await storageCall(env,'session-revoke:'+h,{key:'revoke',action:'revoke',exp:Math.min(sess.exp,Date.now()+3600000)});await db(env).delete('session:'+h);user.sessionHashes=(user.sessionHashes||[]).filter(x=>x!==h);const token=await makeSession(env,user,req,sess.cred,['session_rotated']);return json(pubUser(user,token))}
return json(pubUser(user,tok))}
if(url.pathname.startsWith('/referral'))return json({ok:false,error:'sign in required'},401);
return json({ok:false,error:'not found'},404);
}catch(e){return json({ok:false,error:'Authentication refused'},(url.pathname==='/auth/audit'||url.pathname==='/auth/refresh')?401:400)}}};
