(function () {
  try {
    var t = localStorage.getItem("expirivo-theme");
    if (t === "dark" || t === "light") {
      document.documentElement.setAttribute("data-theme", t);
    }
  } catch (e) {}
})();
