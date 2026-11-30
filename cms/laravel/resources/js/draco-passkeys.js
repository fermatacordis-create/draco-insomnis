/*
 * Draco Insomnis for Laravel: passkeys in the browser (docs/adr/0009). No build step, no dependency.
 * Printed by @dracoPasskeys. Buttons with data-draco-passkey="register", "login" or "confirm" work by
 * themselves; data-auto starts one when the page opens. window.DracoPasskeys has the same calls for
 * your own JavaScript: register(name), login(remember), confirm(), supported().
 */
(function () {
  'use strict';
  if (window.DracoPasskeys) {
    return;
  }
  var script = document.currentScript;
  var base = (script && script.getAttribute('data-base')) || '/draco/passkeys';
  var b = function (s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) { s += '='; }
    var r = atob(s), a = new Uint8Array(r.length);
    for (var i = 0; i < r.length; i++) { a[i] = r.charCodeAt(i); }
    return a;
  };
  var e = function (x) {
    var a = new Uint8Array(x), s = '';
    for (var i = 0; i < a.length; i++) { s += String.fromCharCode(a[i]); }
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  var csrf = function () {
    var m = document.querySelector('meta[name="csrf-token"]');
    if (m) { return { 'X-CSRF-TOKEN': m.getAttribute('content') }; }
    var c = document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]+)/);
    return c ? { 'X-XSRF-TOKEN': decodeURIComponent(c[1]) } : {};
  };
  var call = function (method, path, body) {
    var headers = Object.assign({ 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, csrf());
    return fetch(base + path, { method: method, credentials: 'same-origin', headers: headers, body: body ? JSON.stringify(body) : undefined })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok) { var err = new Error(j.message || 'error'); err.data = j; err.status = r.status; throw err; }
          return j;
        });
      });
  };
  var prep = function (o) {
    o.challenge = b(o.challenge);
    (o.excludeCredentials || o.allowCredentials || []).forEach(function (c) { c.id = b(c.id); });
    if (o.user) { o.user.id = b(o.user.id); }
    return o;
  };
  var register = function (name) {
    return call('GET', '/register/options').then(function (o) {
      return navigator.credentials.create({ publicKey: prep(o) });
    }).then(function (c) {
      return call('POST', '/register', { name: name || '', id: c.id, clientDataJSON: e(c.response.clientDataJSON), attestationObject: e(c.response.attestationObject) });
    });
  };
  var assertion = function (kind, extra) {
    return call('GET', '/' + kind + '/options').then(function (o) {
      return navigator.credentials.get({ publicKey: prep(o) });
    }).then(function (c) {
      var r = c.response;
      return call('POST', '/' + kind, Object.assign({
        id: c.id, clientDataJSON: e(r.clientDataJSON), authenticatorData: e(r.authenticatorData),
        signature: e(r.signature), userHandle: r.userHandle ? e(r.userHandle) : ''
      }, extra || {}));
    });
  };
  window.DracoPasskeys = {
    register: register,
    login: function (remember) { return assertion('login', { remember: !!remember }); },
    confirm: function () { return assertion('confirm'); },
    supported: function () { return !!(window.PublicKeyCredential && navigator.credentials); }
  };
  var run = function (t) {
    var kind = t.getAttribute('data-draco-passkey');
    var msg = document.querySelector(t.getAttribute('data-message') || '#draco-passkey-message');
    var say = function (text) { if (msg) { msg.textContent = text; msg.hidden = false; } };
    if (!window.DracoPasskeys.supported()) { say(t.getAttribute('data-unsupported') || 'This browser cannot use passkeys.'); return; }
    t.disabled = true;
    if (msg) { msg.hidden = true; }
    var p;
    if (kind === 'register') {
      var n = document.querySelector(t.getAttribute('data-name') || '#draco-passkey-name');
      p = register(n ? n.value : '');
    } else if (kind === 'login') {
      var rem = document.querySelector(t.getAttribute('data-remember') || 'input[name="remember"]');
      p = window.DracoPasskeys.login(rem && rem.checked);
    } else {
      p = window.DracoPasskeys.confirm();
    }
    p.then(function (out) {
      if (out && out.redirect) { window.location.href = out.redirect; } else { window.location.reload(); }
    }, function (err) {
      t.disabled = false;
      say((err && err.data && err.data.message) || t.getAttribute('data-cancelled') || 'The passkey was not used. Try again.');
    });
  };
  document.addEventListener('click', function (ev) {
    var t = ev.target.closest && ev.target.closest('[data-draco-passkey]');
    if (t) { ev.preventDefault(); run(t); }
  });
  var auto = function () { document.querySelectorAll('[data-draco-passkey][data-auto]').forEach(run); };
  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', auto); } else { auto(); }
})();
