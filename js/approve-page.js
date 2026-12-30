"use strict";
const $ = id => document.getElementById(id);
const gate = window.MsrPasskeyGate;
// A relying product may suggest a target, but the owner must confirm
// the exact normalized target and username before any approval prompt.
const params = new URLSearchParams(location.search);
if (params.get("target")) $("target").value = params.get("target");
if (params.get("username")) $("username").value = params.get("username");
function status(msg, error = false) {
  $("status").textContent = msg;
  $("status").style.color = error ? "#c0392b" : "#1e8449";
}
function username() {
  const value = gate.normalizeUsername($("username").value);
  $("username").value = value;
  return value;
}
function target() {
  const fixed = $("target").value.trim().replace(/^h+ttps:\/\//i,"https://")
    .replace(/^https:\/([^/])/i,"https://$1");
  let url;
  try { url = new URL(fixed); } catch { throw new Error("Enter an HTTPS target"); }
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.hash)
    throw new Error("Enter an HTTPS target without credentials, port or fragment");
  $("target").value = url.href;
  return url.href;
}
function busy(value) {
  $("register").disabled = value;
  $("approve").disabled = value;
}
function clearApproval() { $("token").value = ""; $("tokenWrap").hidden = true; }
$("register").onclick = async () => {
  busy(true); clearApproval();
  try {
    const name = username();
    const result = await gate.enroll(name,$("bootstrap").value,() =>
      window.confirm("Replace the registered passkey for " + name +
        "? Authenticate with the existing device-bound passkey first."));
    status(result ? "Device-bound passkey registered." : "Replacement cancelled.");
  } catch (e) { status(e.message,true); }
  finally { $("bootstrap").value=""; busy(false); }
};
$("approve").onclick = async () => {
  busy(true); clearApproval();
  try {
    const name = username(), exactTarget = target();
    const reason = $("reason").value.trim() || "own-site security check";
    if (!window.confirm("Approve this exact Security96 check?\nAccount: " + name +
        "\nTarget: " + exactTarget + "\nReason: " + reason)) {
      status("Approval cancelled."); return;
    }
    const proof = await gate.authenticate(name,"approve");
    const result = await gate.post("/api/approval/approve",{
      product:"Security96",approval:"device+fingerprint",username:name,
      target:exactTarget,requested_by:name,reason,gateToken:proof.gateToken});
    if (result.approved !== true || result.target !== exactTarget ||
        result.approver !== name || result.deviceBound !== true ||
        typeof result.approval_token !== "string" || !result.approval_token)
      throw new Error("Approval was not confirmed for this account and target");
    $("token").value=result.approval_token;
    $("tokenWrap").hidden=false;
    status("Approved for " + exactTarget + ". Token expires in 5 minutes.");
  } catch (e) { status(e.message,true); }
  finally { $("bootstrap").value=""; busy(false); }
};
