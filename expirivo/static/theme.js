(function () {
  try {
    var t = localStorage.getItem("expirivo-theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    }
    if (localStorage.getItem("expirivo-skin") === "sunrise") {
      document.documentElement.setAttribute("data-skin", "sunrise");
    }
    var w = parseInt(localStorage.getItem("expirivo-side-w"), 10);
    if (w >= 180 && w <= 440) {
      document.documentElement.style.setProperty("--side-w-user", w + "px");
    }
  } catch (e) {}
})();
