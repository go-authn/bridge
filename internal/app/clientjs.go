// SPDX-License-Identifier: BSD-3-Clause

package app

import "net/http"

// clientJS is the browser half of the client actions (design 6.2): for a form
// marked data-gate it asks the bridge to begin the action named by data-action
// (on the client named by data-client, if any, with the form's fields as
// params), has the administrator's key sign the challenge, and finishes. The
// one-time secret of a create or a rotation is written into the page with
// textContent, never kept anywhere, and is gone at the next load. Served from
// this origin (script-src 'self'); the same for everybody; holds no secret.
const clientJS = `"use strict";
(function () {
  var root = document.getElementById("cg");
  if (!root) { return; }
  var status = document.getElementById("cg-status");
  var csrf = root.getAttribute("data-csrf");
  function word(key) { return root.getAttribute("data-" + key) || ""; }
  function say(s) { status.textContent = s; }

  function dec(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }
  function enc(buf) {
    var b = new Uint8Array(buf), s = "";
    for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function post(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error"
    }).then(function (r) {
      return r.text().then(function (t) {
        if (!r.ok) { throw new Error(t || String(r.status)); }
        return JSON.parse(t);
      });
    });
  }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    say(word("unsupported"));
    return;
  }

  function params(form) {
    var p = {};
    Array.prototype.forEach.call(form.elements, function (e) {
      if (!e.name || e.disabled) { return; }
      if (e.type === "checkbox" || e.type === "radio") {
        if (e.checked) { p[e.name] = e.value; }
        return;
      }
      if (e.type === "submit" || e.type === "button") { return; }
      if (e.value !== "") { p[e.name] = e.value; }
    });
    return p;
  }

  // run: begin, sign, finish. The server holds the action; what is signed is
  // bound to its digest, so nothing here can change what is done.
  function run(form) {
    var req = { csrf: csrf, action: form.getAttribute("data-action"), client: form.getAttribute("data-client") || "", params: params(form) };
    return post("action/begin", req).then(function (b) {
      var pk = b.publicKey;
      pk.challenge = dec(pk.challenge);
      pk.allowCredentials = (pk.allowCredentials || []).map(function (c) {
        return { type: c.type, id: dec(c.id), transports: c.transports };
      });
      return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
        var r = cred.response;
        if (!r.userHandle) { throw new Error("no user handle"); }
        return post("action/finish", {
          csrf: csrf,
          handle: b.handle,
          id: enc(cred.rawId),
          clientDataJSON: enc(r.clientDataJSON),
          authenticatorData: enc(r.authenticatorData),
          signature: enc(r.signature),
          userHandle: enc(r.userHandle)
        });
      });
    });
  }

  function done(form, out) {
    var res = out && out.result ? out.result : {};
    if (res.secret) {
      var box = document.getElementById("cg-secret-box");
      document.getElementById("cg-secret-id").textContent = res.id || "";
      document.getElementById("cg-secret").textContent = res.secret;
      box.hidden = false;
      Array.prototype.forEach.call(document.querySelectorAll("form[data-gate]"), function (f) { f.hidden = true; });
      say(word("done"));
      box.scrollIntoView();
      return;
    }
    var after = form.getAttribute("data-after");
    if (after && after.charAt(0) !== "/" && after.indexOf(":") < 0) { location.assign(after); } else { location.reload(); }
  }

  Array.prototype.forEach.call(document.querySelectorAll("form[data-gate]"), function (form) {
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var q = form.getAttribute("data-confirm");
      if (q && !window.confirm(q)) { return; }
      var btns = form.querySelectorAll("button");
      Array.prototype.forEach.call(btns, function (b) { b.disabled = true; });
      say(word("waiting"));
      run(form).then(function (out) { done(form, out); }).catch(function (e) {
        Array.prototype.forEach.call(btns, function (b) { b.disabled = false; });
        if (e && e.name === "NotAllowedError") { say(word("cancelled")); }
        else { say(word("failed").replace("%s", String(e && e.message ? e.message : e).slice(0, 300))); }
      });
    });
  });
})();
`

// clientScript serves clientJS at /account/clients/gate.js.
func (s *server) clientScript(w http.ResponseWriter, r *http.Request) {
	if !s.clientPortalOn() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(clientJS))
}
