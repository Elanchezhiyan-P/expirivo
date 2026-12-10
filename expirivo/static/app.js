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

    // Confirmation prompt for low-risk destructive forms (channel delete).
    document.addEventListener("submit", function (ev) {
      var msg = ev.target && ev.target.getAttribute && ev.target.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) { ev.preventDefault(); }
    });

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
})();
