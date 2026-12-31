/* MSR 4096 dashboard: one script. Session keys match signup/signin:
   sessionStorage msr4096_session, localStorage msr_token + msr4096_user.
   Secrets (one-time code / recovery phrase) are never stored or shown here. */
(function () {
  var API = '';
  function $(id) { return document.getElementById(id); }
  function show(id, on) { var el = $(id); if (el) el.classList.toggle('hidden', !on); }
  function set(id, v) { var el = $(id); if (!el) return; var f = el.closest ? el.closest('.field') : null; if (v == null || v === '') { if (f) f.classList.add('hidden'); el.textContent = ''; } else { if (f) f.classList.remove('hidden'); el.textContent = v; } }
  function status(msg) { var el = $('dashStatus'); if (el) el.textContent = msg || ''; }
  function clearLegacy(){try{['msr4096_session','msr_token','msr4096_token','msr4096_profile','msr4096_username','msr4096_user','msr4096Customer'].forEach(function(k){sessionStorage.removeItem(k);localStorage.removeItem(k)});}catch(e){}}
  function signedOut(msg) {
    show('emptyState', true); show('accountCard', false); show('pricingCard', false);
    show('referralCard', false); show('signOutCard', false);
    var w = $('welcome'); if (w) w.textContent = 'Sign in to see your account.';
    status(msg || '');
  }
  function referral(u) {
    var base = String(u.username || u.email || 'friend').toLowerCase().replace(/[^a-z0-9]/g, '');
    var h = 0; for (var i = 0; i < base.length; i++) { h = ((h << 5) - h + base.charCodeAt(i)) >>> 0; }
    var code = 'MSR96-' + ((base.slice(0, 4).toUpperCase() || 'USER') + h.toString(36).toUpperCase()).slice(0, 8);
    var link = 'https://msr4096.com/signup.html?ref=' + encodeURIComponent(code);
    set('referralCode', code); set('referralLink', link);
    var cp = $('copyReferral');
    if (cp) cp.onclick = function () {
      function ok() { var s = $('referralStatus'); if (s) s.textContent = 'Referral link copied. Send it to your friends.'; }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(link).then(() => {
          var s = $('referralStatus'); if (s) s.textContent = 'Referral link copied. Send it to your friends.';
        }).catch(() => {
          var s = $('referralStatus'); if (s) s.textContent = 'Failed to copy referral link. Please copy manually.';
        });
      } else {
        var s = $('referralStatus'); if (s) s.textContent = 'Clipboard API unavailable. Please copy the referral link manually.';
      }
    };
    var sh = $('shareReferral');
    if (sh) sh.href = 'https://wa.me/?text=' + encodeURIComponent('Protect your accounts with MSR 4096 - free for personal use. Sign up with my referral link: ' + link);
  }
  function render(u) {
    show('emptyState', false); show('accountCard', true); show('pricingCard', true);
    show('referralCard', true); show('signOutCard', true);
    var w = $('welcome'); if (w) w.textContent = 'Welcome' + (u.name ? ', ' + u.name : '') + '.';
    set('customerName', u.name); set('customerEmail', u.email); set('customerPhone', u.phone);
    set('customerUsername', u.username); var _plan=String(u.tier||u.plan||'free').toLowerCase(); set('customerPlan', _plan==='free'?'Personal — FREE':_plan.charAt(0).toUpperCase()+_plan.slice(1));
    set('customerDevice', u.devices_registered != null ? String(u.devices_registered) + ' registered' : ''); set('customerDate', u.created_at ? new Date(u.created_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : ''); set('customerFingerprint', (u.passkey_registered || u.devices_registered > 0) ? 'Registered \u2713' : '');
    referral(u); status('');
  }
  function load() {
    clearLegacy();
    status('Loading your account...');
    fetch(API + '/auth/me', {credentials:'same-origin',cache:'no-store',redirect:'error'})
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { return { ok: r.ok, d: d }; }); })
      .then(function (res) {
        if (!res.ok || !res.d || res.d.ok === false) {
          signedOut('Session could not be verified: ' + ((res.d && res.d.error) || 'please sign in again.'));
          return;
        }
        render(res.d.user || res.d);
      })
      .catch(function (e) { signedOut('Could not reach the server to load your account: ' + (e && e.message ? e.message : 'network error') + '. Please sign in again.'); });
  }
  function signOutNow(btn){if(btn)btn.disabled=true;status('Signing out...');fetch('/auth/logout',{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json'},body:'{}'}).then(function(r){if(!r.ok)throw Error('Logout not confirmed');clearLegacy();signedOut('Signed out.');location.href='signin.html?mode=return';}).catch(function(){clearLegacy();signedOut('Local view cleared. Server logout could not be confirmed; do not use this tab for sensitive tasks.');});}
  var out=$('startSignOut');if(out)out.addEventListener('click',function(){signOutNow(out)});
  load();
})();
