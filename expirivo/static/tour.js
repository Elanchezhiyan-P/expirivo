/* First-visit guided tour (driver.js). Starts once on the dashboard; the account menu replays it. */
(function () {
  "use strict";
  var SEEN = "expirivo-tour-seen";
  var STEPS = [
    [null, "Welcome to Expirivo", "It reminds you before certificates, domains, keys, licences and contracts expire. This short tour shows where things are."],
    ['.nav a[href="/items"]', "Items", "Everything you track, with search, filters and a board view by urgency."],
    [".nav .nav-add", "Add an item", "Enter a name, a type and an expiry date. Alerts follow from there."],
    ['.nav a[href="/schedule"]', "Calendar", "Expiry dates month by month."],
    ["#palette-open", "Search", "Find an item or jump to any page. Ctrl K opens it too."],
    ['.nav a[href="/sources"]', "Sources", "Connect your platform so expiry dates arrive by themselves."],
    ["#usermenu-btn", "Settings", "Open your name for settings: connect Slack, Teams or email there so alerts reach you."]
  ];

  function visible(selector) {
    var el = document.querySelector(selector);
    return el && el.getClientRects().length ? el : null;
  }

  function remember() {
    try { localStorage.setItem(SEEN, "1"); } catch (e) {}
  }

  function start() {
    var menu = document.getElementById("usermenu");
    if (menu && !menu.hidden) { document.getElementById("usermenu-btn").click(); }
    var steps = [];
    STEPS.forEach(function (s) {
      var el = s[0] ? visible(s[0]) : null;
      if (s[0] && !el) { return; } // not on this page, this screen size or this role
      var step = { popover: { title: s[1], description: s[2] } };
      if (el) { step.element = el; }
      steps.push(step);
    });
    remember();
    window.driver.js.driver({
      showProgress: true,
      animate: !window.matchMedia("(prefers-reduced-motion: reduce)").matches,
      popoverClass: "tour-popover",
      steps: steps
    }).drive();
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (!window.driver) { return; }
    document.addEventListener("click", function (ev) {
      if (ev.target.closest && ev.target.closest("[data-start-tour]")) { setTimeout(start, 0); }
    });
    var seen = true; // without storage, never start unasked
    try { seen = localStorage.getItem(SEEN) === "1"; } catch (e) {}
    if (!seen && location.pathname === "/") { start(); }
  });
})();
