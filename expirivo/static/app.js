(function () {
  "use strict";

  function currentTheme() {
    var t = document.documentElement.getAttribute("data-theme");
    if (t) { return t; }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function syncToggle(btn) {
    var dark = currentTheme() === "dark";
    btn.setAttribute("aria-pressed", dark ? "true" : "false");
    var label = btn.querySelector("span");
    if (label) { label.textContent = dark ? "Light theme" : "Dark theme"; }
  }

  // ---- dialog (create, edit and delete forms open in a modal) ----
  var opener = null;

  function modal() { return document.getElementById("modal"); }

  // Replaces window.confirm: stops the submit and asks in a dialog; OK submits the form again.
  var pending = null;

  function askConfirm(ev, msg) {
    var form = ev.target;
    if (form.__confirmed) { form.__confirmed = false; return; }
    var dlg = document.getElementById("confirm");
    if (!dlg || !dlg.showModal) { return; }
    ev.preventDefault();
    pending = { form: form, submitter: ev.submitter || null };
    document.getElementById("confirm-msg").textContent = msg;
    dlg.showModal();
    document.getElementById("confirm-cancel").focus();
  }

  function clearModal() {
    var body = document.getElementById("modal-body");
    if (body) { body.innerHTML = ""; }
    if (opener && document.contains(opener)) { opener.focus(); }
    opener = null;
  }

  function closeModal() {
    var d = modal();
    if (d && d.open) { d.close(); }
    clearModal();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      syncToggle(btn);
      btn.addEventListener("click", function () {
        var next = currentTheme() === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        try { localStorage.setItem("expirivo-theme", next); } catch (e) {}
        syncToggle(btn);
      });
    }

    // Forms marked data-save-on-change keep their submit button disabled until a value differs
    // from what the page loaded with (changing it back disables it again).
    function formState(form) {
      var parts = [];
      Array.prototype.forEach.call(form.elements, function (el) {
        if (!el.name || el.name === "csrf_token" || el.disabled) { return; }
        if (el.type === "checkbox" || el.type === "radio") { parts.push(el.name + "=" + el.checked); }
        else { parts.push(el.name + "=" + el.value); }
      });
      return parts.join("&");
    }
    document.querySelectorAll("form[data-save-on-change]").forEach(function (form) {
      var save = form.querySelector("button[type=submit]");
      if (!save) { return; }
      var initial = formState(form);
      function sync() { save.disabled = formState(form) === initial; }
      form.addEventListener("input", sync);
      form.addEventListener("change", sync);
      form.addEventListener("reset", function () { setTimeout(sync, 0); });
      sync();
    });

    // The greeting follows the visitor's own clock; the server's text is the fallback.
    var hr = new Date().getHours();
    var hello = hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening";
    document.querySelectorAll("[data-greeting]").forEach(function (el) { el.textContent = hello; });

    // Download buttons: save text already on the page (secrets shown once) as a local file.
    document.addEventListener("click", function (ev) {
      var btn = ev.target.closest && ev.target.closest("[data-download]");
      if (!btn) { return; }
      var lines = [];
      var head = btn.getAttribute("data-download-header");
      if (head) { lines.push(head, ""); }
      document.querySelectorAll(btn.getAttribute("data-download-target")).forEach(function (el) {
        lines.push(("value" in el && el.value) ? el.value : el.textContent.trim());
      });
      var url = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain" }));
      var a = document.createElement("a");
      a.href = url;
      a.download = btn.getAttribute("data-download");
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    });

    // Confirmation for forms marked data-confirm, shown in the app's own dialog.
    document.addEventListener("submit", function (ev) {
      var msg = ev.target && ev.target.getAttribute && ev.target.getAttribute("data-confirm");
      if (msg) { askConfirm(ev, msg); }
    });
    var cdlg = document.getElementById("confirm");
    if (cdlg) {
      document.getElementById("confirm-cancel").addEventListener("click", function () { cdlg.close(); });
      cdlg.addEventListener("click", function (ev) { if (ev.target === cdlg) { cdlg.close(); } });
      document.getElementById("confirm-ok").addEventListener("click", function () {
        var form = pending && pending.form, submitter = pending && pending.submitter;
        cdlg.close("ok");
        if (form) {
          form.__confirmed = true;
          if (form.requestSubmit) { form.requestSubmit(submitter || undefined); } else { form.submit(); }
        }
      });
      cdlg.addEventListener("close", function () {
        var back = pending && (pending.submitter || pending.form.querySelector("button"));
        if (cdlg.returnValue !== "ok" && back) { back.focus(); }
        cdlg.returnValue = "";
        pending = null;
      });
    }

    var d = modal();
    if (d) {
      // Cancel and the close button, wherever they appear inside the dialog.
      d.addEventListener("click", function (ev) {
        if (ev.target === d) { closeModal(); return; } // click on the backdrop
        var c = ev.target.closest && ev.target.closest("[data-close]");
        if (c) { ev.preventDefault(); closeModal(); }
      });
      // Esc and close() both end up here: empty the body and give focus back.
      d.addEventListener("close", clearModal);
    }
  });

  document.addEventListener("htmx:beforeRequest", function (ev) {
    var target = ev.detail && ev.detail.target;
    if (target && target.id === "modal-body") { opener = ev.detail.elt; }
  });

  document.addEventListener("htmx:afterSwap", function (ev) {
    var t = ev.detail && ev.detail.target;
    if (!t) { return; }
    // Open the dialog once its content has been loaded.
    if (t.id === "modal-body") {
      var d = modal();
      if (d && !d.open && typeof d.showModal === "function") { d.showModal(); }
      return;
    }
    // Move focus to the updated region after HTMX swaps so keyboard and
    // screen reader users are not left behind.
    if (t.id === "messages") { t.setAttribute("tabindex", "-1"); t.focus(); }
  });
  // ---- form helpers: quick dates, tag suggestions, copy-friendly fields ----
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function isoDate(d) { return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest && ev.target.closest("[data-add-days],[data-add-tag]");
    if (!el) { return; }
    var input = document.querySelector(el.getAttribute("data-target"));
    if (!input) { return; }
    if (el.hasAttribute("data-add-days")) {
      var base = el.getAttribute("data-from");
      var d = base ? new Date(base + "T00:00:00") : new Date();
      d.setHours(0, 0, 0, 0);
      d.setDate(d.getDate() + parseInt(el.getAttribute("data-add-days"), 10));
      input.value = isoDate(d);
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } else {
      var tag = el.getAttribute("data-add-tag");
      var have = input.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean);
      if (have.indexOf(tag) === -1) { have.push(tag); }
      input.value = have.join(", ");
    }
    input.focus();
  });

  document.addEventListener("focusin", function (ev) {
    if (ev.target.matches && ev.target.matches("[data-select-all]")) { ev.target.select(); }
  });

  var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---- command palette: Ctrl/Cmd+K, search items and jump to any page ----
  var pal = document.getElementById("palette");
  if (pal) {
    var pin = document.getElementById("palette-input");
    var plist = document.getElementById("palette-list");
    var commands = [];
    var shown = [];
    var active = 0;
    var seq = 0;
    var timer = null;
    var itemHits = [];

    var collect = function () {
      commands = [];
      document.querySelectorAll("#palette-commands a").forEach(function (a) {
        commands.push({ label: a.textContent.trim(), group: a.getAttribute("data-group") || "Go to", keys: a.getAttribute("data-keys") || "", el: a });
      });
      var theme = document.getElementById("theme-toggle");
      if (theme) { commands.push({ label: "Switch light or dark theme", group: "Actions", keys: "theme dark light mode", el: theme }); }
    };

    var matches = function (cmd, q) {
      var hay = (cmd.label + " " + cmd.keys).toLowerCase();
      return q.split(/\s+/).every(function (w) { return hay.indexOf(w) !== -1; });
    };

    var paint = function () {
      plist.innerHTML = "";
      var lastGroup = "";
      shown.forEach(function (r, i) {
        if (r.group !== lastGroup) {
          var g = document.createElement("li");
          g.className = "palette-group";
          g.setAttribute("role", "presentation");
          g.textContent = r.group;
          plist.appendChild(g);
          lastGroup = r.group;
        }
        var li = document.createElement("li");
        li.className = "palette-row" + (i === active ? " active" : "");
        li.id = "pal-" + i;
        li.setAttribute("role", "option");
        li.setAttribute("aria-selected", i === active ? "true" : "false");
        var main = document.createElement("span");
        main.className = "palette-main";
        main.textContent = r.label;
        li.appendChild(main);
        if (r.sub) {
          var sub = document.createElement("span");
          sub.className = "palette-sub" + (r.status ? " st-" + r.status : "");
          sub.textContent = r.sub;
          li.appendChild(sub);
        }
        li.addEventListener("mousemove", function () { if (active !== i) { active = i; paint(); } });
        li.addEventListener("click", function () { run(r); });
        plist.appendChild(li);
      });
      if (!shown.length) {
        var none = document.createElement("li");
        none.className = "palette-empty";
        none.setAttribute("role", "presentation");
        none.textContent = "Nothing found. Try a different word.";
        plist.appendChild(none);
      }
      pin.setAttribute("aria-activedescendant", shown.length ? "pal-" + active : "");
      var cur = document.getElementById("pal-" + active);
      if (cur && cur.scrollIntoView) { cur.scrollIntoView({ block: "nearest" }); }
    };

    var refresh = function () {
      var q = pin.value.trim().toLowerCase();
      var cmds = commands.filter(function (cm) { return !q || matches(cm, q); }).map(function (cm) {
        return { label: cm.label, group: cm.group, run: cm };
      });
      var hits = q.length >= 2 ? itemHits : [];
      shown = hits.concat(cmds).slice(0, 24);
      active = 0;
      paint();
    };

    var run = function (r) {
      pal.close();
      setTimeout(function () {
        if (r.url) { window.location.href = r.url; } else if (r.run && r.run.el) { r.run.el.click(); }
      }, 0);
    };

    var search = function () {
      var q = pin.value.trim();
      clearTimeout(timer);
      if (q.length < 2) { itemHits = []; refresh(); return; }
      var mine = ++seq;
      timer = setTimeout(function () {
        fetch("/search.json?q=" + encodeURIComponent(q), { credentials: "same-origin", headers: { Accept: "application/json" } })
          .then(function (r) { return r.ok ? r.json() : []; })
          .then(function (rows) {
            if (mine !== seq) { return; }
            itemHits = rows.map(function (x) { return { label: x.name, sub: x.type + " · " + x.when, status: x.status, group: "Items", url: x.url }; });
            refresh();
          })
          .catch(function () {});
      }, 140);
    };

    var openPalette = function () {
      if (pal.open) { return; }
      var d = modal();
      if (d && d.open) { return; }
      collect();
      itemHits = [];
      pin.value = "";
      refresh();
      pal.showModal();
      pin.focus();
    };

    pin.addEventListener("input", function () { refresh(); search(); });
    pin.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") { if (shown.length) { active = (active + 1) % shown.length; paint(); } ev.preventDefault(); }
      else if (ev.key === "ArrowUp") { if (shown.length) { active = (active - 1 + shown.length) % shown.length; paint(); } ev.preventDefault(); }
      else if (ev.key === "Enter") { if (shown[active]) { run(shown[active]); } ev.preventDefault(); }
    });
    pal.addEventListener("click", function (ev) { if (ev.target === pal) { pal.close(); } });
    var openBtn = document.getElementById("palette-open");
    if (openBtn) { openBtn.addEventListener("click", openPalette); }
    document.addEventListener("keydown", function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        if (pal.open) { pal.close(); } else { openPalette(); }
      }
    });
  }

  // ---- bulk selection on the items list ----
  function bulkState(form) {
    var boxes = form.querySelectorAll("[data-bulk]");
    var n = 0;
    boxes.forEach(function (b) { if (b.checked) { n += 1; } });
    var bar = document.getElementById("bulkbar");
    var all = form.querySelector("[data-bulk-all]");
    if (all) { all.checked = n > 0 && n === boxes.length; all.indeterminate = n > 0 && n < boxes.length; }
    if (bar) {
      document.getElementById("bulk-n").textContent = String(n);
      bar.hidden = n === 0;
    }
  }
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (!t || !t.matches) { return; }
    var form = t.closest ? t.closest("#bulk-form") : null;
    if (!form) { return; }
    if (t.matches("[data-bulk-all]")) {
      form.querySelectorAll("[data-bulk]").forEach(function (b) { b.checked = t.checked; });
    }
    if (t.id === "bulk-action") {
      var own = document.getElementById("bulk-owner");
      own.hidden = t.value !== "owner";
      own.required = t.value === "owner";
      if (!own.hidden) { own.focus(); }
    }
    bulkState(form);
  });
  document.addEventListener("click", function (ev) {
    if (ev.target && ev.target.id === "bulk-clear") {
      var form = document.getElementById("bulk-form");
      form.querySelectorAll("[data-bulk],[data-bulk-all]").forEach(function (b) { b.checked = false; });
      bulkState(form);
    }
  });
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form || form.id !== "bulk-form") { return; }
    var act = document.getElementById("bulk-action");
    var n = document.getElementById("bulk-n").textContent;
    if (act && act.value === "delete") { askConfirm(ev, "Delete " + n + " selected item(s)? This cannot be undone."); }
  });

  // ---- account menu: avatar button opens a small menu above it ----
  var umb = document.getElementById("usermenu-btn");
  var um = document.getElementById("usermenu");
  if (umb && um) {
    var setMenu = function (open) {
      um.hidden = !open;
      umb.setAttribute("aria-expanded", open ? "true" : "false");
    };
    var menuItems = function () { return Array.prototype.slice.call(um.querySelectorAll('[role="menuitem"]')); };
    umb.addEventListener("click", function (ev) {
      var open = um.hidden;
      setMenu(open);
      if (open && ev.detail === 0 && menuItems()[0]) { menuItems()[0].focus(); }
    });
    document.addEventListener("click", function (ev) {
      if (!um.hidden && !um.contains(ev.target) && !umb.contains(ev.target)) { setMenu(false); }
    });
    um.addEventListener("click", function (ev) {
      var t = ev.target.closest ? ev.target.closest(".menu-item") : null;
      if (t && t.id === "theme-toggle") { setTimeout(function () { setMenu(false); }, 120); }
    });
    document.addEventListener("keydown", function (ev) {
      if (um.hidden) { return; }
      if (ev.key === "Escape") { setMenu(false); umb.focus(); return; }
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        var items = menuItems();
        var i = items.indexOf(document.activeElement);
        i = ev.key === "ArrowDown" ? (i + 1) % items.length : (i - 1 + items.length) % items.length;
        items[i].focus();
        ev.preventDefault();
      }
    });
  }

  // ---- item form: show the fields that belong to the chosen type ----
  // Delegated, so it also works for the form loaded into the dialog.
  document.addEventListener("change", function (ev) {
    var radio = ev.target;
    var typeBox = document.getElementById("type-fields");
    if (!typeBox || !radio || radio.name !== "type" || !radio.checked || !radio.closest("#item-form")) { return; }
    typeBox.querySelectorAll(".tf").forEach(function (fs) {
      var on = fs.getAttribute("data-for") === radio.value && fs.querySelector(".field");
      fs.hidden = !on;
      fs.disabled = !on;
    });
    var sourceHint = document.getElementById("source-hint");
    if (sourceHint) { sourceHint.hidden = radio.value !== "certificate" && radio.value !== "domain"; }
    var nameIn = document.getElementById("if-name");
    if (nameIn && radio.getAttribute("data-hint")) { nameIn.placeholder = radio.getAttribute("data-hint"); }
  });

  // ---- item form: picking an owner who is a user fills in their email ----
  // Delegated, so it also works for the form loaded into the dialog.
  function ownerEmail(people, owner) {
    var key = owner.trim().toLowerCase().replace(/\s+/g, " ");
    if (!key) { return ""; }
    var dotted = key.replace(/ /g, ".");
    // as on the server: username or email first, then a name only one person has
    var exact = "";
    var named = [];
    people.querySelectorAll("li").forEach(function (li) {
      var user = li.getAttribute("data-user").toLowerCase();
      var mail = li.getAttribute("data-email").toLowerCase();
      if (!exact && (key === user || key === mail || dotted === user || dotted === mail.split("@")[0])) { exact = li.getAttribute("data-email"); }
      if (key === li.getAttribute("data-name").toLowerCase()) { named.push(li.getAttribute("data-email")); }
    });
    return exact || (named.length === 1 ? named[0] : "");
  }
  document.addEventListener("input", function (ev) {
    var t = ev.target;
    if (!t || t.id !== "if-owner") { return; }
    var mail = document.getElementById("if-oemail");
    var people = document.getElementById("owner-people");
    if (!mail || !people) { return; }
    // only an address this code filled in, or the one the form opened with, is replaced
    var filled = mail.getAttribute("data-filled");
    if (mail.value !== "" && mail.value !== (filled === null ? mail.defaultValue : filled)) { return; }
    var found = ownerEmail(people, t.value);
    if (found) {
      mail.value = found;
      mail.setAttribute("data-filled", found);
    } else if (filled && mail.value === filled) {
      mail.value = "";
    }
  });

  // ---- a select marked data-autosubmit saves as soon as it changes ----
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t && t.matches && t.matches("select[data-autosubmit]") && t.form) { t.form.requestSubmit(); }
  });

  // ---- show or hide a password field ----
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t || !t.getAttribute || !t.getAttribute("data-toggle-password")) { return; }
    var input = document.querySelector(t.getAttribute("data-toggle-password"));
    if (!input) { return; }
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    t.textContent = show ? "Hide" : "Show";
    t.setAttribute("aria-pressed", show ? "true" : "false");
    t.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });

  // ---- appearance: automatic, light or dark (kept in this browser) ----
  var themeSel = document.getElementById("theme-select");
  if (themeSel) {
    themeSel.value = document.documentElement.getAttribute("data-theme") || "";
    themeSel.addEventListener("change", function () {
      var root = document.documentElement;
      if (themeSel.value) { root.setAttribute("data-theme", themeSel.value); } else { root.removeAttribute("data-theme"); }
      try { if (themeSel.value) { localStorage.setItem("expirivo-theme", themeSel.value); } else { localStorage.removeItem("expirivo-theme"); } } catch (e) {}
    });
  }

  // ---- items: remember the List or Board choice in this browser ----
  document.querySelectorAll(".view-switch a").forEach(function (a) {
    a.addEventListener("click", function () {
      try { localStorage.setItem("expirivo-view", a.href.indexOf("view=board") !== -1 ? "board" : "list"); } catch (e) {}
    });
  });
  try {
    if (window.location.pathname === "/items" && document.querySelector(".view-switch") && !/[?&]view=/.test(window.location.search) &&
        localStorage.getItem("expirivo-view") === "board") {
      window.location.replace("/items?" + (window.location.search ? window.location.search.slice(1) + "&" : "") + "view=board");
    }
  } catch (e) {}

  // ---- phone layout: filters fold away until asked for ----
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (t && t.id === "filters-toggle") {
      var f = document.getElementById("filters");
      var open = f.classList.toggle("open");
      t.setAttribute("aria-expanded", open ? "true" : "false");
    }
  });

  // ---- toasts: flash messages float, then leave on their own ----
  function wireToast(el) {
    if (!el || el.getAttribute("data-wired")) { return; }
    el.setAttribute("data-wired", "1");
    var gone = function () {
      if (!el.parentNode) { return; }
      el.classList.add("leaving");
      setTimeout(function () { if (el.parentNode) { el.parentNode.removeChild(el); } }, reduceMotion ? 0 : 260);
    };
    el.addEventListener("click", gone);
    if (!el.classList.contains("alert-error")) { setTimeout(gone, 6000); }
  }
  var msgs = document.getElementById("messages");
  if (msgs) {
    msgs.querySelectorAll(".alert").forEach(wireToast);
    new MutationObserver(function () { msgs.querySelectorAll(".alert").forEach(wireToast); }).observe(msgs, { childList: true });
  }

  // ---- top progress bar for page loads and HTMX requests ----
  var bar = document.getElementById("progress");
  if (bar) {
    var pending = 0;
    var show = function () { pending += 1; bar.classList.add("on"); };
    var hide = function () { pending = Math.max(0, pending - 1); if (!pending) { bar.classList.remove("on"); } };
    document.addEventListener("htmx:beforeRequest", show);
    document.addEventListener("htmx:afterRequest", hide);
    window.addEventListener("beforeunload", function () { bar.classList.add("on"); });
    window.addEventListener("pageshow", function () { pending = 0; bar.classList.remove("on"); });
  }

  // ---- numbers count up on the dashboard ----
  if (!reduceMotion) {
    document.querySelectorAll(".tile-count").forEach(function (el) {
      var end = parseInt(el.textContent, 10);
      if (!(end > 0)) { return; }
      var start = null;
      var dur = Math.min(900, 300 + end * 12);
      var tick = function (ts) {
        if (start === null) { start = ts; }
        var p = Math.min((ts - start) / dur, 1);
        el.textContent = String(Math.round(end * (1 - Math.pow(1 - p, 3))));
        if (p < 1) { requestAnimationFrame(tick); }
      };
      el.textContent = "0";
      requestAnimationFrame(tick);
    });
  }

  // ---- keyboard shortcuts: n new item, / search, g d dashboard, g i items ----
  var gPending = false;
  document.addEventListener("keydown", function (ev) {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) { return; }
    var t = ev.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) { return; }
    var d = modal();
    if (d && d.open) { return; }
    if (gPending) {
      gPending = false;
      if (ev.key === "d") { window.location.href = "/"; ev.preventDefault(); }
      else if (ev.key === "i") { window.location.href = "/items"; ev.preventDefault(); }
      return;
    }
    if (ev.key === "g") { gPending = true; setTimeout(function () { gPending = false; }, 1200); return; }
    if (ev.key === "n") {
      var add = document.querySelector('a[href="/items/new"]');
      if (add) { ev.preventDefault(); add.click(); }
    } else if (ev.key === "/") {
      var q = document.getElementById("f-q");
      if (q) { ev.preventDefault(); q.focus(); } else if (document.querySelector('a[href="/items"]')) { ev.preventDefault(); window.location.href = "/items"; }
    }
  });

  // ---- live password checks: the rules for a new password, and whether the confirmation matches ----
  // The same rules as validate_account on the server, which has the final say.
  var PW_RULES = {
    length: function (v) { var n = Array.from(v).length; return n >= 12 && n <= 128; },
    lower: function (v) { return /\p{Ll}/u.test(v); },
    upper: function (v) { return /\p{Lu}/u.test(v); },
    number: function (v) { return /\p{Nd}/u.test(v); },
    symbol: function (v) { return /[^\p{L}\p{N}\s]/u.test(v); }
  };
  function checkRules(input) {
    document.querySelectorAll(input.getAttribute("data-pw-rules") + " [data-rule]").forEach(function (li) {
      var ok = PW_RULES[li.getAttribute("data-rule")](input.value);
      li.classList.toggle("is-ok", ok);
      li.classList.toggle("is-bad", !ok && input.value !== "");
      li.querySelector(".pw-state").textContent = ok ? " (done)" : " (needed)";
    });
  }
  function checkMatch(input) {
    var el = document.querySelector(input.getAttribute("data-pw-status"));
    var other = document.querySelector(input.getAttribute("data-pw-match"));
    if (!el || !other) { return; }
    var same = input.value === other.value;
    el.textContent = input.value ? (same ? "Passwords match" : "Passwords do not match") : "";
    el.classList.toggle("is-ok", !!input.value && same);
    el.classList.toggle("is-bad", !!input.value && !same);
  }
  document.addEventListener("input", function (ev) {
    var t = ev.target;
    if (!t || !t.hasAttribute || !(t.hasAttribute("data-pw-rules") || t.hasAttribute("data-pw-match"))) { return; }
    // The server's error is about the previous attempt.
    var field = t.closest(".field");
    if (field) {
      field.classList.remove("has-error");
      var old = field.querySelector(".field-error");
      if (old) { old.remove(); }
    }
    if (t.hasAttribute("data-pw-match")) { checkMatch(t); return; }
    checkRules(t);
    if (t.id) {
      document.querySelectorAll('[data-pw-match="#' + t.id + '"]').forEach(checkMatch);
    }
  });

  // ---- live email check: the server repeats every rule and has the final say ----
  function emailProblem(input, value) {
    if (!/^[^@\s]+@[^@\s]+\.[^@\s.]{2,}$/.test(value)) { return "Enter a complete email address, like name@company.com"; }
    var domain = value.slice(value.lastIndexOf("@") + 1).toLowerCase();
    var blocked = (input.getAttribute("data-blocked") || "").split(" ").filter(Boolean);
    // the address an account already has is left alone, as on the server
    if (value.toLowerCase() === input.defaultValue.trim().toLowerCase() && input.hasAttribute("data-saved")) { return ""; }
    var disposable = blocked.some(function (d) { return domain === d || domain.endsWith("." + d); });
    return disposable ? "Temporary email addresses are not accepted. Use your work or personal address." : "";
  }
  function checkEmail(input) {
    var el = document.querySelector(input.getAttribute("data-email-status"));
    if (!el || input.readOnly) { return; }
    var value = input.value.trim();
    if (!el.hasAttribute("data-initial")) { el.setAttribute("data-initial", el.textContent); }
    var problem = value ? emailProblem(input, value) : "";
    el.textContent = value ? problem || "Email looks good" : el.getAttribute("data-initial");
    el.classList.toggle("is-bad", !!problem);
    el.classList.toggle("is-ok", !!value && !problem);
    var field = input.closest(".field");
    if (field) {
      field.classList.remove("has-error");
      var old = field.querySelector(".field-error");
      if (old) { old.remove(); }
    }
  }
  document.addEventListener("input", function (ev) {
    var t = ev.target;
    if (t && t.hasAttribute && t.hasAttribute("data-email-status")) { checkEmail(t); }
  });

  // ---- forms marked data-gate: the button waits until there is something valid to send ----
  // data-gate="changed" also waits for an edit. Without JavaScript the buttons stay usable.
  function formReady(form) {
    var inputs = Array.from(form.querySelectorAll("input:not([type=hidden])"));
    var valid = inputs.every(function (i) {
      if (i.required && !i.value.trim()) { return false; }
      if (i.hasAttribute("data-pw-rules")) {
        return Object.keys(PW_RULES).every(function (rule) { return PW_RULES[rule](i.value); });
      }
      var other = i.getAttribute("data-pw-match");
      if (other) { return i.value === document.querySelector(other).value; }
      return !(i.hasAttribute("data-email-status") && !i.readOnly && emailProblem(i, i.value.trim()));
    });
    if (!valid) { return false; }
    var picked = Array.from(form.querySelectorAll("select option")).some(function (o) {
      var list = o.parentNode;
      var initial = list.querySelector("option[selected]") || list.options[0];
      return o.selected && o !== initial;
    });
    return form.getAttribute("data-gate") !== "changed" || picked || inputs.some(function (i) { return i.value !== i.defaultValue; });
  }
  function gate(form) {
    form.querySelectorAll("button[type=submit]").forEach(function (b) { b.disabled = !formReady(form); });
  }
  ["input", "change"].forEach(function (type) {
    document.addEventListener(type, function (ev) {
      var form = ev.target && ev.target.closest && ev.target.closest("form[data-gate]");
      if (form) { gate(form); }
    });
  });
  document.querySelectorAll("form[data-gate]").forEach(gate);
})();
