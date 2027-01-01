/* MSR 4096 private enrolment: no user-supplied identity, no recovery code,
   no session before a fresh signed assertion. A passkey is not hardware attestation. */
(function(){
 'use strict';
 const $=id=>document.getElementById(id),start=$('go'),out=$('out'),account=$('accountId'),finish=$('finish');
 if(!start)return;
 const enc=b=>{let v='';for(const n of new Uint8Array(b))v+=String.fromCharCode(n);return btoa(v).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
 const dec=s=>{if(typeof s!=='string'||!s||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('Invalid server challenge');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0)).buffer};
 async function post(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',redirect:'error',cache:'no-store',body:JSON.stringify(body)});const d=await r.json();if(!r.ok||d.ok!==true)throw Error('Authentication request refused. Please retry on your trusted device.');return d}
 const say=s=>{out.textContent=s};
 try{for(const k of ['msr4096_session','msr_token','msr4096_token','msr4096_profile','msr4096_username','msr4096_user','msr4096Customer','msr4096Ref']){sessionStorage.removeItem(k);localStorage.removeItem(k)}}catch{}
 let running=false;
 start.onclick=async()=>{
  if(running)return;running=true;start.disabled=true;finish.hidden=true;account.textContent='';
  try{
   if(!window.PublicKeyCredential||!navigator.credentials)throw Error('This browser cannot enrol a verified device.');
   say('Creating a private device identity…');
   const opt=await post('/auth/register/options',{});
   const pk=opt.publicKey;pk.challenge=dec(pk.challenge);pk.user.id=dec(pk.user.id);
   const credential=await navigator.credentials.create({publicKey:pk});
   if(!credential)throw Error('Device enrolment canceled.');
   const d=await post('/auth/register/verify',{pendingId:opt.pendingId,credential:{id:credential.id,type:credential.type,response:{clientDataJSON:enc(credential.response.clientDataJSON),attestationObject:enc(credential.response.attestationObject)}}});
   if(d.registrationPending!==true||!/^msr-[a-f0-9]{32}$/.test(d.account_id)||!d.challengeId||!d.publicKey)throw Error('Enrolment service not ready.');
   const proof=d.publicKey;proof.challenge=dec(proof.challenge);proof.allowCredentials=proof.allowCredentials.map(c=>({id:dec(c.id),type:'public-key'}));
   if(!proof.allowCredentials.length)throw Error('Registered credential missing.');
   say('Confirm your device once more to activate your account…');
   const signed=await navigator.credentials.get({publicKey:proof});
   if(!signed)throw Error('Device proof canceled.');
   const result=await post('/auth/login/verify',{challengeId:d.challengeId,credential:{id:signed.id,type:signed.type,response:{clientDataJSON:enc(signed.response.clientDataJSON),authenticatorData:enc(signed.response.authenticatorData),signature:enc(signed.response.signature),userHandle:signed.response.userHandle?enc(signed.response.userHandle):null}}});
   if(result.username!==d.account_id)throw Error('Account identity could not be confirmed.');
   account.textContent=result.username;finish.hidden=false;say('Your device is verified. Save your account ID; it is an identifier, not a password.');
   return;
  }catch(e){say(e.name==='NotAllowedError'?'Device verification was canceled or timed out. Please try again.':e.message||'Device enrolment failed.');start.disabled=false;}finally{running=false}
 };
 $('copyAccount').onclick=async()=>{try{await navigator.clipboard.writeText(account.textContent);say('Account ID copied. Keep it somewhere you control.')}catch{say('Select and copy the account ID manually.')}};
})();
