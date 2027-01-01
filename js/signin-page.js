/* Every login requires fresh registered-device proof. Session: same-origin HttpOnly cookie. */
(function(){
 'use strict';
 const $=id=>document.getElementById(id),id=$('account'),go=$('go'),out=$('out');if(!id||!go)return;
 const enc=b=>{let s='';for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
 const dec=s=>{if(typeof s!=='string'||!s||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('Invalid challenge');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0)).buffer};
 async function post(path,body){const r=await fetch(path,{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const j=await r.json();if(!r.ok||j.ok!==true)throw Error('Sign-in refused. Use your registered device and account ID.');return j}
 try{for(const k of ['msr4096_session','msr_token','msr4096_token','msr4096_profile','msr4096_username','msr4096_user','msr_user','msr4096Customer']){sessionStorage.removeItem(k);localStorage.removeItem(k)}}catch{}
 let busy=false;
 async function login(){
  const username=id.value.trim().toLowerCase();
  if(!/^[a-z0-9_.-]{3,80}$/.test(username)){out.textContent='Enter your account ID (or existing username). Not email or phone.';id.focus();return}
  if(busy)return;busy=true;go.disabled=true;out.textContent='Confirm your trusted device…';
  try{
   if(!window.PublicKeyCredential||!navigator.credentials)throw Error('Device verification is unavailable in this browser.');
   const d=await post('/auth/login/options',{username});const pk=d.publicKey;
   pk.challenge=dec(pk.challenge);pk.allowCredentials=pk.allowCredentials.map(c=>({type:'public-key',id:dec(c.id)}));
   if(!pk.allowCredentials.length)throw Error('No trusted credential on this site.');pk.userVerification='required';
   const c=await navigator.credentials.get({publicKey:pk});if(!c)throw Error('Device verification canceled.');
   const v=await post('/auth/login/verify',{challengeId:d.challengeId,credential:{id:c.id,type:c.type,response:{clientDataJSON:enc(c.response.clientDataJSON),authenticatorData:enc(c.response.authenticatorData),signature:enc(c.response.signature),userHandle:c.response.userHandle?enc(c.response.userHandle):null}}});
   if(v.username!==username)throw Error('Account identity could not be verified.');
   out.textContent='Verified. Opening dashboard…';location.href='/dashboard';
  }catch(e){out.textContent=e.name==='NotAllowedError'?'Verification canceled or timed out. Please retry.':e.message||'Sign-in failed.';}finally{busy=false;go.disabled=false}
 }
 $('signinForm').onsubmit=e=>{e.preventDefault();login()};
 const recovery=$('showRecovery');if(recovery)recovery.onclick=e=>{e.preventDefault();const el=$('recovery');el.classList.toggle('hidden');recovery.setAttribute('aria-expanded',String(!el.classList.contains('hidden')))};
})();
