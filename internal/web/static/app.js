(function () {
  "use strict";

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (form && form.dataset && form.dataset.confirm) {
      if (!window.confirm(form.dataset.confirm)) {
        ev.preventDefault();
      }
    }
  });

  if (window.LecternSettings) {
    var selects = document.querySelectorAll("[data-theme-select]");
    for (var i = 0; i < selects.length; i += 1) {
      window.LecternSettings.bindThemeSelect(selects[i]);
    }
    var toggles = document.querySelectorAll("[data-theme-toggle]");
    for (var j = 0; j < toggles.length; j += 1) {
      window.LecternSettings.bindThemeToggle(toggles[j]);
    }
  }

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function flashButton(btn, label) {
    if (!btn) return;
    if (!btn.dataset.origLabel) {
      btn.dataset.origLabel = btn.textContent;
    }
    btn.textContent = label;
    if (btn._copyTimer) {
      window.clearTimeout(btn._copyTimer);
    }
    btn._copyTimer = window.setTimeout(function () {
      btn.textContent = btn.dataset.origLabel;
      btn._copyTimer = null;
    }, 1800);
  }

  document.addEventListener("click", function (ev) {
    var btn =
      ev.target && ev.target.closest
        ? ev.target.closest("[data-copy-target]")
        : null;
    if (!btn) return;
    var targetId = btn.dataset.copyTarget;
    if (!targetId) return;
    var el = document.getElementById(targetId);
    if (!el) return;
    var text = el.textContent || "";
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(
        function () {
          flashButton(btn, "Copied");
        },
        function () {
          flashButton(btn, fallbackCopy(text) ? "Copied" : "Copy failed");
        },
      );
    } else {
      flashButton(btn, fallbackCopy(text) ? "Copied" : "Copy failed");
    }
  });
})();
