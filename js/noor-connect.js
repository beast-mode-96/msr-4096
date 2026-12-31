"use strict";
(() => {
  const TARGET = "https://noor.msr4096.com";
  const API = "https://msr-4096.sultanramzanrana.workers.dev";
  const state = new URL(location.href).searchParams.get("state") || "";
  const form = document.getElementById("noor-form"), status = document.getElementById("status");
  const button = document.getElementById("confirm");
  const opener = window.opener;
  let ready = false;
  if(location.origin !== "https://msr4096.com" || !opener || !/^[a-f0-9]{64}$/.test(state)) {
    button.disabled = true; status.textContent = "Open this page from Noor."; return;
  }
  button.disabled = true;
  window.addEventListener("message", event => {
    if(event.origin !== TARGET || event.source !== opener || event.data?.type !== "noor:ready" || event.data.state !== state) return;
    ready = true; button.disabled = false;
  });
  opener.postMessage({type:"msr:noor-ready",state}, TARGET);
  const decode = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")), c=>c.charCodeAt(0));
  const encode = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  async function post(path,body) {
    const r = await fetch(API+"/auth/noor/"+path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(15000)});
    const data=await r.json(); if(!r.ok||data.ok!==true)throw Error("Verification failed"); return data;
  }
  form.addEventListener("submit", async event => {
    event.preventDefault(); if(!ready || button.disabled)return;
    button.disabled=true; status.textContent="Confirm on your registered device.";
    try {
      const o=await post("options",{username:document.getElementById("username").value});
      const publicKey={...o.publicKey,challenge:decode(o.publicKey.challenge),allowCredentials:o.publicKey.allowCredentials.map(c=>({...c,id:decode(c.id)}))};
      if(publicKey.rpId!=="msr4096.com" || publicKey.userVerification!=="required" || !publicKey.allowCredentials.length)throw Error("Invalid options");
      const credential=await navigator.credentials.get({publicKey});
      const r=credential.response;
      const grant=await post("verify",{challengeId:o.challengeId,credential:{id:credential.id,response:{clientDataJSON:encode(r.clientDataJSON),authenticatorData:encode(r.authenticatorData),signature:encode(r.signature)}}});
      if(!/^noor_[A-Za-z0-9_-]{43}$/.test(grant.token)||!Number.isFinite(grant.expires_at)||grant.expires_at<=Date.now())throw Error("Invalid grant");
      opener.postMessage({type:"msr:noor-grant",state,token:grant.token,expiresAt:grant.expires_at},TARGET);
      status.textContent="Connected. Return to Noor."; window.close();
    }catch{status.textContent="Could not verify. Use a registered, device-bound MSR credential and try again.";button.disabled=false;}
  });
})();