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

  // Keep the admin scan port in step with the selected scan type.
  const adminScanType = document.getElementById("scan-type");
  const adminScanPort = document.getElementById("scan-port");
  const adminScanDeep = document.getElementById("scan-deep-row");
  if (adminScanType && adminScanPort) {
    const syncScanType = () => {
      const value = adminScanType.value === "ssh-host" ? adminScanType.dataset.sshDefault : adminScanType.dataset.tlsDefault;
      if (value) adminScanPort.value = value;
      if (adminScanDeep) adminScanDeep.hidden = adminScanType.value !== "tls";
    };
    adminScanType.addEventListener("change", syncScanType);
    syncScanType();
  }

  // Bulk scan selection and action guards.
  const bulkForm = document.getElementById("scan-bulk-form");
  if (bulkForm) {
    const selectAll = document.getElementById("scan-select-all");
    const boxes = Array.from(document.querySelectorAll(".scan-select"));
    const count = document.getElementById("scan-selected-count");
    const selectAllBtn = document.getElementById("scan-select-all-btn");
    const update = () => {
      const selected = boxes.filter((b) => b.checked).length;
      if (count) count.textContent = selected + " selected";
      if (selectAll) {
        selectAll.checked = boxes.length > 0 && selected === boxes.length;
        selectAll.indeterminate = selected > 0 && selected < boxes.length;
      }
      if (selectAllBtn) {
        selectAllBtn.textContent = boxes.length > 0 && selected === boxes.length ? "Clear selection" : "Select all";
      }
    };
    if (selectAll) {
      selectAll.addEventListener("change", () => {
        boxes.forEach((b) => { b.checked = selectAll.checked; });
        update();
      });
    }
    boxes.forEach((b) => b.addEventListener("change", update));
    if (selectAllBtn) {
      selectAllBtn.addEventListener("click", () => {
        const allSelected = boxes.length > 0 && boxes.every((b) => b.checked);
        boxes.forEach((b) => { b.checked = !allSelected; });
        update();
      });
    }
    update();
    bulkForm.addEventListener("submit", (ev) => {
      const selected = boxes.filter((b) => b.checked).length;
      if (selected === 0) {
        ev.preventDefault();
        window.alert("Select at least one scan.");
        return;
      }
      const action = ev.submitter && ev.submitter.value;
      if (action === "delete" && !window.confirm("Delete the selected scans permanently?")) {
        ev.preventDefault();
      }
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
