const UPSTREAM="https://msr-4096.sultanramzanrana.workers.dev";
const ORIGINS=new Set(["https://msr4096.com","https://www.msr4096.com","https://msr-4096.pages.dev"]);
const COOKIE="__Host-msr96_session";
const TOKEN=/^[A-Za-z0-9_-]{43}$/;
const POST=new Set(["/auth/register/options","/auth/register/verify","/auth/login/options","/auth/login/verify","/auth/first-signin","/auth/logout","/auth/refresh"]);
const GET=new Set(["/auth/me","/auth/devices","/auth/audit","/auth/check-username"]);
const SESSION_RESPONSE=new Set(["/auth/login/verify","/auth/refresh"]);
const COOKIE_PATH="; Path=/; Secure; HttpOnly; SameSite=Strict";
function json(status,body,extra={}){
 return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",...extra}})
}
async function read(message,max){
 const size=message.headers.get("content-length");if(size!==null&&(!/^\d+$/.test(size)||Number(size)>max))throw Error("size");
 const reader=message.body?.getReader();if(!reader)throw Error("body");let total=0;const parts=[];
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max){void reader.cancel().catch(()=>{});throw Error("size")}parts.push(value)}}finally{reader.releaseLock()}
 const bytes=new Uint8Array(total);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.byteLength}return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes))
}
export async function handleAuthProxy(request,fetchImpl=fetch){
 const u=new URL(request.url),method=request.method,path=u.pathname;
 if(!ORIGINS.has(u.origin))return json(403,{ok:false,error:"Origin refused"});
 if(!((method==="POST"&&POST.has(path))||(method==="GET"&&GET.has(path))))return json(404,{ok:false,error:"Route refused"});
 const browserOrigin=request.headers.get("origin"),site=request.headers.get("sec-fetch-site");
 if((browserOrigin&&browserOrigin!==u.origin)||(method==="POST"&&browserOrigin!==u.origin)||(site&&site!=="same-origin"&&site!=="none"))return json(403,{ok:false,error:"Origin refused"});
 if(request.headers.has("authorization"))return json(403,{ok:false,error:"Client authorization refused"});
 const upstream=new URL(path==="/auth/check-username"?"/check-username":path,UPSTREAM);
 if(path==="/auth/check-username"){const ids=u.searchParams.getAll("username");if(ids.length!==1||!/^[a-z0-9_.-]{3,32}$/i.test(ids[0])||[...u.searchParams.keys()].length!==1)return json(400,{ok:false,error:"Invalid username"});upstream.searchParams.set("username",ids[0])}
 else if(u.search)return json(400,{ok:false,error:"Query refused"});
 const cookies=(request.headers.get("cookie")||"").split(";").map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+"="));
 const token=cookies.length===1?cookies[0].slice(COOKIE.length+1):"";
 if(cookies.length>1||(token&&!TOKEN.test(token)))return json(401,{ok:false,error:"Invalid session"},{ "Set-Cookie":COOKIE+"=; Max-Age=0"+COOKIE_PATH});
 const h=new Headers({"Accept":"application/json","Origin":u.origin,"User-Agent":request.headers.get("user-agent")||""});
 // Cloudflare ingress supplies the address; do not forward any client-supplied X-Forwarded-For or cookie.
 const ip=request.headers.get("cf-connecting-ip");if(ip)h.set("CF-Connecting-IP",ip);
 if(token&&["/auth/me","/auth/devices","/auth/audit","/auth/logout","/auth/refresh"].includes(path))h.set("Authorization","Bearer "+token);
 let body;
 if(method==="POST"){
  if(request.headers.get("content-type")?.split(";")[0].trim().toLowerCase()!=="application/json")return json(415,{ok:false,error:"JSON required"});
  let val;try{val=await read(request,65536);if(!val||typeof val!=="object"||Array.isArray(val))throw Error("body")}catch{return json(400,{ok:false,error:"Invalid request"})}
  body=JSON.stringify(val);h.set("Content-Type","application/json")
 }
 try{
  if(path==="/auth/first-signin"||path==="/auth/register/options"||path==="/auth/register/verify"){
   const health=await fetchImpl(UPSTREAM+"/health",{method:"GET",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(5000)});
   const meta=await read(health,4096);if(!health.ok||meta?.authBoundary!==2)return json(503,{ok:false,error:"Device-proof service not updated. Use Return login."});
  }
  const r=await fetchImpl(upstream.href,{method,headers:h,...(body?{body}:{}),redirect:"error",cache:"no-store",signal:AbortSignal.timeout(15000)});
  if(r.status>=300&&r.status<400||r.headers.get("content-type")?.split(";")[0].trim().toLowerCase()!=="application/json")throw Error("response");
  const data=await read(r,65536);if(!data||typeof data!=="object"||Array.isArray(data))throw Error("response");
  if(!r.ok||data.ok!==true){return json(r.ok?502:r.status,{ok:false,error:"Authentication request refused"},path==="/auth/logout"||r.status===401?{"Set-Cookie":COOKIE+"=; Max-Age=0"+COOKIE_PATH}:{})}
  if(path==="/auth/first-signin"&&(data.session_token||data.deviceProofRequired!==true||!data.challengeId||!data.publicKey))return json(503,{ok:false,error:"Device-proof service not updated"});
  const session=data.session_token;
  delete data.session_token;delete data.token;delete data.sessionToken;
  if(path==="/auth/register/verify"){if(session||data.registered!==true)return json(503,{ok:false,error:"Registration service not updated"});return json(200,data)}
  if(path==="/auth/login/verify"&&data.deviceVerified===true&&!session)return json(200,{ok:true,deviceVerified:true});
  if(SESSION_RESPONSE.has(path)){
   if(typeof session!=="string"||!TOKEN.test(session)||data.expires_in!==3600)throw Error("session");
   return json(200,data,{"Set-Cookie":COOKIE+"="+session+"; Max-Age=3600"+COOKIE_PATH});
  }
  if(path==="/auth/logout")return json(200,{ok:true,signed_out:true},{"Set-Cookie":COOKIE+"=; Max-Age=0"+COOKIE_PATH});
  return json(200,data)
 }catch{return json(503,{ok:false,error:"Authentication service unavailable"},path==="/auth/logout"?{"Set-Cookie":COOKIE+"=; Max-Age=0"+COOKIE_PATH}:{})}
}
export const onRequest=({request})=>handleAuthProxy(request);
