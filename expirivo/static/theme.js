(function () {
  try {
    var t = localStorage.getItem("expirivo-theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    }
    var skin = localStorage.getItem("expirivo-skin");
    if (skin && /^[a-z]+$/.test(skin)) {
      document.documentElement.setAttribute("data-skin", skin);
    }
    ["size", "layout"].forEach(function (k) {
      var v = localStorage.getItem("expirivo-" + k);
      if (v && /^[a-z]+$/.test(v)) { document.documentElement.setAttribute("data-" + k, v); }
    });
    var w = parseInt(localStorage.getItem("expirivo-side-w"), 10);
    if (w >= 180 && w <= 440) {
      document.documentElement.style.setProperty("--side-w-user", w + "px");
    }
  } catch (e) {}
})();
