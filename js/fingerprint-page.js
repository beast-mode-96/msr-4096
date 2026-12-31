"use strict";
const $ = id => document.getElementById(id);
const gate = window.MsrPasskeyGate;
function status(msg,error=false) {
  $("status").textContent=msg;
  $("status").style.color=error?"#c0392b":"#1e8449";
}
function username() {
  const value=gate.normalizeUsername($("username").value);
  $("username").value=value;
  return value;
}
function busy(value) { $("register").disabled=value; $("signin").disabled=value; }
$("register").onclick=async()=>{
  busy(true);
  try {
    const name=username();
    const result=await gate.enroll(name,$("bootstrap").value,()=>
      window.confirm("Replace the registered passkey for " + name +
        "? Authenticate with the existing device-bound passkey first."));
    status(result?"Device-bound passkey registered.":"Replacement cancelled.");
  } catch(e){status(e.message,true);}
  finally{$("bootstrap").value="";busy(false);}
};
$("signin").onclick=async()=>{
  busy(true);
  try {
    await gate.authenticate(username(),"signin");
    status("Device-bound passkey verified. To open your account dashboard, use the account sign-in page.");
  } catch(e){status(e.message,true);}
  finally{$("bootstrap").value="";busy(false);}
};
