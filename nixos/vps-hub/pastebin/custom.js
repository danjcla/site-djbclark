// pastebin.freedomincluded.org: sign in before Paste (nginx injects this into wastebin's pages; not part of wastebin).
// Reading is public; creating a paste needs tailnet or a login. Before the editor form submits, ask nginx
// (/_pb/can-post, a 1x1 GIF: loads = may post, 401 = not). If not, keep the draft in sessionStorage (this tab only; never the
// password field), go to the sign-in chooser, and restore the draft when the editor loads again.
// nginx enforces the rule on POST /new itself, so this script is only for a friendlier flow.
(function () {
  "use strict";
  var KEY = "pastebin-draft";
  var form = document.getElementById("form");
  if (!form || form.getAttribute("action") !== "/new") return;

  function saveDraft() {
    var d = {};
    Array.prototype.forEach.call(form.elements, function (el) {
      if (!el.name || el.disabled || el.type === "password" || el.type === "file") return;
      if (el.type === "checkbox") d[el.name] = el.checked;
      else if (el.type === "radio") { if (el.checked) d[el.name] = el.value; }
      else d[el.name] = el.value;
    });
    try { sessionStorage.setItem(KEY, JSON.stringify(d)); return true; } catch (e) { return false; }
  }

  function restoreDraft() {
    var raw;
    try { raw = sessionStorage.getItem(KEY); } catch (e) { return; }
    if (!raw) return;
    try { sessionStorage.removeItem(KEY); } catch (e) {}
    var d;
    try { d = JSON.parse(raw); } catch (e) { return; }
    var text = form.elements.namedItem("text");
    if (text && text.value) return;  // never overwrite something already typed
    Array.prototype.forEach.call(form.elements, function (el) {
      if (!el.name || !Object.prototype.hasOwnProperty.call(d, el.name)) return;
      if (el.type === "checkbox") { el.checked = !!d[el.name]; el.dispatchEvent(new Event("change", { bubbles: true })); }
      else if (el.type === "radio") { el.checked = el.value === d[el.name]; }
      else if (el.type !== "password" && el.type !== "file") { el.value = d[el.name]; el.dispatchEvent(new Event("input", { bubbles: true })); }
    });
    var sel = form.elements.namedItem("extension");
    if (sel && sel.scrollIntoView && sel.selectedOptions && sel.selectedOptions[0]) {
      try { sel.selectedOptions[0].scrollIntoView({ block: "nearest" }); } catch (e) {}
    }
  }

  var allowed = null;  // null: not known yet
  // An image, not fetch(): wastebin's Content-Security-Policy allows img-src 'self' but no connect-src.
  function check() {
    return new Promise(function (resolve) {
      var img = new Image();
      var done = false;
      function fin(v) { if (!done) { done = true; if (v !== null) allowed = v; resolve(v); } }
      img.onload = function () { fin(true); };
      img.onerror = function () { fin(false); };
      setTimeout(function () { fin(null); }, 8000);  // no answer: let the server decide
      img.src = "/_pb/can-post?t=" + Date.now();
    });
  }

  var nativeSubmit = HTMLFormElement.prototype.submit;
  var passing = false;
  function send() {
    passing = true;
    if (form.requestSubmit) form.requestSubmit(); else nativeSubmit.call(form);
    setTimeout(function () { passing = false; }, 0);
  }
  function gate(ev) {
    if (passing || allowed === true) return false;
    if (ev) ev.preventDefault();
    check().then(function (ok) {
      if (ok === false) {
        if (saveDraft()) window.location.assign("/_pb/signin");
        else nativeSubmit.call(form);  // no storage: the server shows the sign-in page
      } else {
        send();
      }
    });
    return true;
  }

  form.addEventListener("submit", function (ev) { gate(ev); }, true);
  // wastebin's Ctrl+S / Ctrl+Enter call form.submit(), which fires no submit event.
  form.submit = function () { if (!gate(null)) nativeSubmit.call(form); };

  restoreDraft();
  check();
})();
// pastebin.freedomincluded.org: "Save to git" and "Save to Plektra" buttons on a paste's page (nginx injects this into wastebin's pages;
// not part of wastebin). They are plain links to /_git/save/<key> and /_git/plektra/<key> (pastebin_git.py), which nginx serves
// only to visitors who may post; anyone else gets the sign-in chooser first and comes back to the same save page.
// Shown only where wastebin itself offers the raw link (a readable paste), so never on password or burn-confirmation pages.
(function () {
  "use strict";
  var key = document.body && document.body.getAttribute("data-paste-id");
  if (!key || !/^[A-Za-z0-9+-]{1,32}(\.[A-Za-z0-9+_-]{1,32})?$/.test(key)) return;
  var raw = document.querySelector('a.nav-button[href="/raw/' + key + '"]');
  if (!raw || !raw.parentNode) return;
  var NS = "http://www.w3.org/2000/svg";

  // Text labels: if wastebin's own nav buttons show a text label next to the icon (a wastebin option), ours do too, built
  // the same way (same element and class, or a plain text node); otherwise icon only, with the name as the tooltip.
  function labelModel(btn) {
    for (var n = btn.firstChild; n; n = n.nextSibling) {
      if (n.nodeType === 3 && n.nodeValue.trim()) return { text: true };
      if (n.nodeType === 1 && n.namespaceURI !== NS && n.textContent.trim()) return { tag: n.tagName.toLowerCase(), cls: n.className };
    }
    return null;
  }
  var model = labelModel(raw);

  function icon(paths) {
    var svg = document.createElementNS(NS, "svg");
    [["viewBox", "0 0 24 24"], ["width", "16"], ["height", "16"], ["fill", "none"], ["stroke", "currentColor"],
     ["stroke-width", "2"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"]].forEach(function (a) { svg.setAttribute(a[0], a[1]); });
    paths.forEach(function (p) {
      var el = document.createElementNS(NS, p[0]);
      Object.keys(p[1]).forEach(function (k) { el.setAttribute(k, p[1][k]); });
      svg.appendChild(el);
    });
    return svg;
  }
  function button(href, title, paths, tip) {
    var a = document.createElement("a");
    a.className = "nav-button";
    a.href = href;
    a.title = tip || title;
    a.setAttribute("aria-label", tip || title);
    a.appendChild(icon(paths));
    if (model) {
      if (model.text) a.appendChild(document.createTextNode(" " + title));
      else { var l = document.createElement(model.tag); if (model.cls) l.className = model.cls; l.textContent = title; a.appendChild(l); }
      a.setAttribute("data-label", "1");
    }
    return a;
  }
  var enc = encodeURIComponent(key).replace(/%2B/gi, "+");
  // git-branch icon; book icon for Plektra
  var git = button("/_git/save/" + enc, "Save to git", [
    ["circle", { cx: "6", cy: "6", r: "3" }], ["circle", { cx: "6", cy: "18", r: "3" }], ["circle", { cx: "18", cy: "6", r: "3" }],
    ["path", { d: "M6 9v6" }], ["path", { d: "M18 9a9 9 0 0 1-9 9" }]]);
  var pk = button("/_git/plektra/" + enc, "Save to Plektra", [
    ["path", { d: "M4 19.5A2.5 2.5 0 0 1 6.5 17H20" }], ["path", { d: "M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" }],
    ["path", { d: "M12 7v6" }], ["path", { d: "M9 10h6" }]], "Save to Plektra as a GitHub issue comment");
  raw.parentNode.insertBefore(pk, raw.nextSibling);
  raw.parentNode.insertBefore(git, raw.nextSibling);

  // Same "may I post?" probe as gate.js (an image: wastebin's CSP has no connect-src). Not allowed: say so in the tooltip;
  // the link still works and leads through the sign-in chooser.
  var img = new Image();
  img.onerror = function () {
    git.title = "Save to git (sign in first)";
    pk.title = "Save to Plektra as a GitHub issue comment (sign in first)";
    git.setAttribute("aria-label", git.title);
    pk.setAttribute("aria-label", pk.title);
    git.setAttribute("data-signin", "1");
    pk.setAttribute("data-signin", "1");
  };
  img.src = "/_pb/can-post?t=" + Date.now();
})();
