(() => {
  "use strict";

  // Confirmation dialogs (CSP-safe: no inline handlers).
  for (const form of document.querySelectorAll("form[data-confirm]")) {
    form.addEventListener("submit", (ev) => {
      if (!window.confirm(form.dataset.confirm || "Continue?")) ev.preventDefault();
    });
  }
  for (const el of document.querySelectorAll("button[data-confirm], a[data-confirm]")) {
    el.addEventListener("click", (ev) => {
      if (!window.confirm(el.dataset.confirm || "Continue?")) ev.preventDefault();
    });
  }

  // Fade success flashes without hiding errors.
  for (const flash of document.querySelectorAll(".ok-flash")) {
    setTimeout(() => { flash.style.transition = "opacity .4s"; flash.style.opacity = "0"; }, 4500);
    setTimeout(() => { flash.remove(); }, 5000);
  }

  // Copy buttons, if a page adds them later.
  window.ksCopy = async (text, btn) => {
    try {
      await navigator.clipboard.writeText(text);
      if (btn) {
        const old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = old; }, 1200);
      }
    } catch {
      if (btn) btn.textContent = "Select manually";
    }
  };
})();
