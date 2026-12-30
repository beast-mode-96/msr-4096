// Run actual browser scripts in a deterministic DOM/WebAuthn mock.
// No real account, real fingerprint, secret, or production request.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
const read = p => readFileSync(new URL("../"+p,import.meta.url),"utf8");
const input = () => ({value:"",hidden:false,disabled:false,style:{},textContent:""});
function fixture(page,{existing=false,confirmed=true,deviceBound=true,failRegister=false,wrongTarget=false,oldServer=false}={}) {
  const fields=Object.fromEntries(["username","bootstrap","register","signin","approve",
    "target","reason","status","token","tokenWrap"].map(x=>[x,input()]));
  fields.username.value="Test Owner";
  fields.bootstrap.value="test-bootstrap-".repeat(3);
  fields.target.value="https://msr4096.com/";
  fields.reason.value="test check";
  fields.token.value="old approval";
  const calls=[], confirms=[], bytes=new Uint8Array([1,2,3]).buffer;
  const options={challenge:"AQID",rpId:"msr4096.com",rp:{id:"msr4096.com",name:"MSR"},
    user:{id:"AQID",name:"testowner",displayName:"testowner"},allowCredentials:[{id:"AQID",type:"public-key"}],
    pubKeyCredParams:[], timeout:60000, authenticatorSelection:{userVerification:"required"},attestation:"none"};
  const fetch=async(path,init)=>{
    const body=JSON.parse(init.body);calls.push({path,body});
    let result;
    if(path.endsWith("/register/options")) result={...options,...(oldServer?{}:{existingCredential:existing})};
    else if(path.endsWith("/auth/options")) result=options;
    else if(path.endsWith("/auth/verify")) result={verified:true,deviceBound,gateToken:"fixture-proof"};
    else if(path.endsWith("/register/verify")) {
      if(failRegister)return {ok:false,json:async()=>({error:"registration refused"})};
      result={registered:true,deviceBound};
    } else if(path==="/api/approval/approve") result={approved:true,deviceBound:true,
      approver:body.username,target:wrongTarget?"https://msr4096.com/other":body.target,approval_token:"fixture-approval"};
    else throw Error("unexpected path "+path);
    return {ok:true,json:async()=>result};
  };
  const window={PublicKeyCredential:function(){},confirm:msg=>{confirms.push(msg);return confirmed;}};
  const context=vm.createContext({window,document:{getElementById:id=>fields[id]},
    location:{search:""},URL,URLSearchParams,atob,btoa,Uint8Array,fetch,
    navigator:{credentials:{get:async()=>({rawId:bytes,response:{authenticatorData:bytes,clientDataJSON:bytes,signature:bytes}}),
      create:async()=>({response:{attestationObject:bytes,clientDataJSON:bytes}})}}});
  vm.runInContext(read("js/passkey-gate.js"),context);
  vm.runInContext(read("js/"+page+"-page.js"),context);
  return {fields,calls,confirms};
}
let checks=0;
for(const page of ["approve","fingerprint"]) {
  const html=read(page+".html");
  assert.ok(html.includes('id="bootstrap" type="password"'));
  assert.ok(html.indexOf("js/passkey-gate.js")<html.indexOf("js/"+page+"-page.js"));
  let x=fixture(page);
  const bootstrap=x.fields.bootstrap.value;
  await x.fields.register.onclick();
  assert.deepEqual(x.calls.map(c=>c.path),["/api/fingerprint/register/options","/api/fingerprint/register/verify"]);
  assert.equal(x.calls[1].body.action,"enroll");
  assert.equal(x.calls[1].body.bootstrapToken,bootstrap);
  assert.equal(x.fields.bootstrap.value,"");
  assert.match(x.fields.status.textContent,/registered/); checks++;
  x=fixture(page,{existing:true});
  await x.fields.register.onclick();
  assert.equal(x.confirms.length,1);
  assert.deepEqual(x.calls.map(c=>c.path),["/api/fingerprint/register/options","/api/fingerprint/auth/options",
    "/api/fingerprint/auth/verify","/api/fingerprint/register/verify"]);
  assert.equal(x.calls[2].body.action,"enroll");
  assert.equal(x.calls[3].body.gateToken,"fixture-proof");
  assert.ok(!Object.hasOwn(x.calls[3].body,"bootstrapToken"));
  assert.equal(x.fields.bootstrap.value,""); checks++;
  x=fixture(page,{existing:true,deviceBound:false});
  await x.fields.register.onclick();
  assert.equal(x.calls.filter(c=>c.path.endsWith("/register/verify")).length,0);
  assert.equal(x.fields.bootstrap.value,""); checks++;
  x=fixture(page,{oldServer:true});
  await x.fields.register.onclick();
  assert.equal(x.calls.length,1);
  assert.equal(x.fields.bootstrap.value,"");
  assert.match(x.fields.status.textContent,/not ready/); checks++;
  x=fixture(page,{failRegister:true});
  await x.fields.register.onclick();
  assert.equal(x.fields.bootstrap.value,"");
  assert.equal(x.fields.register.disabled,false);
  assert.match(x.fields.status.textContent,/refused/); checks++;
}
let x=fixture("approve",{confirmed:false});
await x.fields.approve.onclick();
assert.equal(x.calls.length,0);
assert.equal(x.fields.token.value,"");
assert.equal(x.fields.tokenWrap.hidden,true);
assert.match(x.confirms[0],/https:\/\/msr4096.com\//); checks++;
x=fixture("approve");
await x.fields.approve.onclick();
assert.equal(x.calls.at(-1).body.target,"https://msr4096.com/");
assert.equal(x.fields.token.value,"fixture-approval");
assert.equal(x.fields.tokenWrap.hidden,false); checks++;
x=fixture("approve",{wrongTarget:true});
await x.fields.approve.onclick();
assert.equal(x.fields.token.value,"");
assert.equal(x.fields.tokenWrap.hidden,true); checks++;
x=fixture("fingerprint");
await x.fields.signin.onclick();
assert.match(x.fields.status.textContent,/account sign-in page/);
assert.ok(!x.fields.status.textContent.includes("Signed in")); checks++;
console.log("Passkey frontend harness: "+checks+"/"+checks+" pass");
