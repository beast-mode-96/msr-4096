/* First login: code + registered device proof. Returning login: registered device proof. Master session stays in same-origin HttpOnly cookie. */
(function () {
'use strict';
var API = '';
function $(id) { return document.getElementById(id); }
var modeFirst = $('modeFirst'), modeReturning = $('modeReturning');
var identifierEl = $('email'), codeField = $('codeField'), codeEl = $('code');
var goBtn = $('go'), outEl = $('out'), statusEl = $('status');
if (!modeFirst || !modeReturning || !identifierEl || !goBtn) return;
var confirmBtns = [
{ el: $('confirmDevice'), label: 'Add device', method: 'device' },
{ el: $('confirmNfc'), label: 'Add NFC card (optional)', method: 'nfc' },
{ el: $('confirmFingerprint'), label: 'Add fingerprint', method: 'fingerprint' }
];
confirmBtns.forEach(function (b) { if (b.el) b.el.textContent = b.label; });
modeFirst.textContent = 'First login';
modeReturning.textContent = 'Return login';
var headings = Array.prototype.slice.call(document.querySelectorAll('h2'));
var step2Heading = headings.filter(function (h) { return /^Step 2\./.test(h.textContent.trim()); })[0] || null;
var step3Heading = headings.filter(function (h) { return /^Step 3\./.test(h.textContent.trim()); })[0] || null;
var step2Group = [];
if (step2Heading) { step2Group.push(step2Heading); var n = step2Heading.nextElementSibling; if (n && n.tagName === 'P') step2Group.push(n); }
if (confirmBtns[0].el && confirmBtns[0].el.parentElement) step2Group.push(confirmBtns[0].el.parentElement);
var qs = new URLSearchParams(location.search); var mode = qs.get('mode') === 'return' ? 'return' : 'first'; if (qs.get('u') || qs.get('username')) identifierEl.value = qs.get('u') || qs.get('username');
var busy = false; var introEl = $('intro'); var confirmed = {};
function say(msg) { msg = String(msg).replace(/Cannot read properties[^.]*\./g, 'something went wrong. Please try again.').replace(/\s*Details:.*$/i, '').replace(/https?:\/\/\S+/g, '').replace(/NotReadableError[^.]*\.?/g, 'your device could not be read. Please try again.').replace(/NotAllowedError[^.]*\.?/g, 'the fingerprint prompt was cancelled or timed out. Please try again.').replace(/InvalidStateError[^.]*\.?/g, 'this device is already registered.').replace(/credentials\.(create|get)/g, 'fingerprint step'); if (outEl) { outEl.style.display = 'block'; outEl.textContent = msg; } if (statusEl) statusEl.style.display = 'none'; } if (step2Group[1]) step2Group[1].textContent = 'Confirm with your device or fingerprint.';
function identifier() { return (identifierEl.value || '').trim(); }
function setMode(next) {
mode = next === 'return' ? 'return' : 'first';
document.body.setAttribute('data-msr-login-mode', mode);
modeFirst.setAttribute('aria-pressed', mode === 'first' ? 'true' : 'false');
modeReturning.setAttribute('aria-pressed', mode === 'return' ? 'true' : 'false');
modeFirst.classList.toggle('active', mode === 'first');
modeReturning.classList.toggle('active', mode === 'return');
if (mode === 'first') {
if (codeField) codeField.style.display = '';
step2Group.forEach(function (el) { el.style.display = 'none'; });
if (step3Heading) step3Heading.textContent = 'Step 2. Sign in';
goBtn.textContent = 'Verify code and trusted device';
if (introEl) introEl.textContent = 'First login: verify your one-time code and registered device.'; say('First login: enter the identifier and code, then confirm your registered device.');
} else {
if (codeField) codeField.style.display = 'none';
if (codeEl) codeEl.value = '';
step2Group.forEach(function (el) { el.style.display = 'none'; });
if (step3Heading) step3Heading.textContent = 'Step 2. Sign in';
goBtn.textContent = 'Sign in with device / fingerprint';
if (introEl) introEl.textContent = 'Return login: confirm with your device or fingerprint. No code needed.'; say('Return login: enter your username, email or phone, then confirm with your device or fingerprint.');
}
goBtn.disabled = false;
}
function b64ToBuf(s) { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var bin = atob(s), buf = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); return buf.buffer; }
function bufToB64(buf) { if (!buf) return null; var bytes = new Uint8Array(buf), bin = ''; bytes.forEach(function (b) { bin += String.fromCharCode(b); }); return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function post(path, body) { return fetch(API + path, { method: 'POST', credentials: 'same-origin', redirect:'error', cache:'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok || j.ok === false) throw new Error(j.error || ('Request failed (' + r.status + ')')); return j; }); }); }
function clearLegacy(){try{['msr4096_session','msr_token','msr4096_token','msr4096_profile','msr4096_username','msr4096_user','msr_user','msr4096Customer'].forEach(function(k){sessionStorage.removeItem(k);localStorage.removeItem(k)});}catch(e){}}
function finish(j,id,label){if(!j||j.ok!==true)throw Error('Sign-in refused');clearLegacy();say(label+' successful. Opening your dashboard...');location.href='/dashboard';}
function prove(j){
 if(!j||!j.challengeId||!j.publicKey)throw Error('Trusted device proof unavailable');
 var pk=j.publicKey;pk.challenge=b64ToBuf(pk.challenge);
 pk.allowCredentials=(pk.allowCredentials||[]).map(function(c){return {type:'public-key',id:b64ToBuf(c.id)}});
 if(!pk.allowCredentials.length)throw Error('No credential registered for this site');
 pk.userVerification='required';
 return navigator.credentials.get({publicKey:pk}).then(function(cred){if(!cred)throw Error('Device proof cancelled');return post('/auth/login/verify',{challengeId:j.challengeId,credential:{id:cred.id,type:cred.type,response:{clientDataJSON:bufToB64(cred.response.clientDataJSON),authenticatorData:bufToB64(cred.response.authenticatorData),signature:bufToB64(cred.response.signature),userHandle:bufToB64(cred.response.userHandle)}}});});
}
clearLegacy();
function firstLogin(){var id = identifier(); var rawCode = codeEl ? codeEl.value : ''; var codeMatch = rawCode.match(/MSR96-[A-Za-z0-9]+/i); var code = codeMatch ? ('MSR96-' + codeMatch[0].slice(6).toUpperCase()) : rawCode.trim();
if (!id) { say('First login: enter your username, email or phone first.'); identifierEl.focus(); return; }
if (!code) { say('First login: enter the one-time MSR96 code you received at sign up.'); if (codeEl) codeEl.focus(); return; }
if(!window.PublicKeyCredential||!navigator.credentials){say('A registered device with passkey support is required.');return;}
if (busy) return; busy = true; goBtn.disabled = true;
say('First login: checking your one-time code...');
post('/auth/first-signin', { identifier: id.toLowerCase(), code: code }).then(function (j) { if(j.deviceProofRequired!==true)throw Error('Device proof unavailable'); say('Confirm your registered device.'); return prove(j); }).then(function(j){if(codeEl)codeEl.value='';finish(j,id,'First login');}).catch(function (e) { say('First login failed: ' + e.message); }).then(function () { busy = false; goBtn.disabled = false; });
}
function returnLogin(method) {
var id = identifier();
if (!id) { say('Return login: enter your username, email or phone first.'); identifierEl.focus(); return; }
if (!window.PublicKeyCredential || !navigator.credentials) { say('Return login failed: this browser does not support device / fingerprint passkeys. Use a supported browser and your trusted device.'); return; }
if (busy) return; busy = true; goBtn.disabled = true;
say('Return login: checking your account and opening the device / fingerprint prompt...');
var challengeId = null; post('/auth/login/options', { username: id.toLowerCase(), method: method || 'device' }).then(function (j) {
challengeId = j.challengeId; var pk = j.publicKey || j.options || j;
pk.challenge = b64ToBuf(pk.challenge);
if (pk.allowCredentials) { pk.allowCredentials = pk.allowCredentials.map(function (c) { return { type: c.type || 'public-key', id: b64ToBuf(c.id), transports: c.transports }; }); }
pk.timeout = pk.timeout || 60000; pk.userVerification = 'required';
return navigator.credentials.get({ publicKey: pk });
}).then(function (cred) {
return post('/auth/login/verify', { challengeId: challengeId, credential: { id: cred.id, type: cred.type, response: { clientDataJSON: bufToB64(cred.response.clientDataJSON), authenticatorData: bufToB64(cred.response.authenticatorData), signature: bufToB64(cred.response.signature), userHandle: bufToB64(cred.response.userHandle) } } });
}).then(function (j) { finish(j, id, 'Return login'); }).catch(function (e) {
var msg = e && e.name === 'NotAllowedError' ? 'the device / fingerprint prompt was cancelled or timed out. Tap Return login and try again.' : ((e && e.message) || 'device / fingerprint confirmation failed.');
say('Return login failed: ' + msg);
}).then(function () { busy = false; goBtn.disabled = false; });
}
modeFirst.addEventListener('click', function () { setMode('first'); });
modeReturning.addEventListener('click', function () { setMode('return'); });
goBtn.addEventListener('click', function () { if (mode === 'first') firstLogin(); else returnLogin('device'); });
confirmBtns.forEach(function (b) { if (!b.el) return; b.el.addEventListener('click', function () { if (mode !== 'return') setMode('return'); confirmed[b.method]=true; b.el.textContent=b.label+' \u2713'; say('Return login: '+b.label+' confirmed. '+(confirmed.device&&confirmed.fingerprint?'Now tap Sign in with device / fingerprint.':'Please also confirm '+(!confirmed.device?'Add device':'Add fingerprint')+' before signing in.')); }); });
[identifierEl, codeEl].forEach(function (el) { if (!el) return; el.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); goBtn.click(); } }); });
var recovery=$('showRecovery');if(recovery){recovery.addEventListener('click',function(ev){ev.preventDefault();var rp=$('recovery');if(rp){rp.classList.toggle('hidden');recovery.setAttribute('aria-expanded',String(!rp.classList.contains('hidden')));}});}
setMode(mode);
})();
