// Applied before the page paints, so there is no flash of the wrong theme. "system" follows the device setting.
(function () {
  try {
    var t = localStorage.getItem("secagent-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) { /* storage blocked: follow the device */ }
})();
