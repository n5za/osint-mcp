/* SIGNAL — boot and global interactions. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  function isTyping(event) {
    const el = event.target;
    return el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable);
  }

  function focusToolSearch() {
    S.navigate("#/tools");
    setTimeout(() => S.$("#toolSearch")?.focus(), 120);
  }

  function bindTokenGate() {
    S.$("#tokenForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const token = S.$("#tokenInput").value.trim();
      if (!token) return;
      S.state.token = token;
      sessionStorage.setItem("signal.token", token);
      S.state.meta = null;
      S.$("#tokenGate").hidden = true;
      S.toast("Console unlocked", "ok");
      S.route();
    });
  }

  function bindChrome() {
    S.$("#menuBtn")?.addEventListener("click", () => {
      S.$("#sidebar")?.classList.toggle("open");
    });
    S.$("#engineChip")?.addEventListener("click", () => S.navigate("#/doctor"));
    S.$("#paletteTrigger")?.addEventListener("click", () => S.openPalette());
    S.$("#clearPins")?.addEventListener("click", () => {
      S.state.pins.clear();
      S.savePins();
      S.paintSidebar();
      S.toast("Pins cleared", "info");
      if (S.state.route === "tools") S.route();
    });
    S.$("#nav")?.addEventListener("click", () => {
      S.$("#sidebar")?.classList.remove("open");
    });
    document.addEventListener("click", (event) => {
      const link = event.target.closest('a[href^="#/"]');
      if (!link) return;
      const sidebar = S.$("#sidebar");
      if (sidebar && sidebar.contains(link)) sidebar.classList.remove("open");
    });
  }

  function bindKeys() {
    document.addEventListener("keydown", (event) => {
      const mod = event.metaKey || event.ctrlKey;
      if (mod && event.key.toLowerCase() === "k") {
        event.preventDefault();
        S.togglePalette();
        return;
      }
      if (event.key === "Escape") {
        if (S.state.paletteOpen) { S.closePalette(); return; }
        if (!S.$("#drawer").hidden) { S.closeDrawer(); return; }
        S.$("#sidebar")?.classList.remove("open");
        return;
      }
      if (isTyping(event) || mod || event.altKey) return;
      if (event.key === "/") {
        event.preventDefault();
        focusToolSearch();
        return;
      }
      if (event.key === "?") {
        event.preventDefault();
        S.navigate("#/doctor");
        return;
      }
      if (/^[1-6]$/.test(event.key)) {
        const route = ["dashboard", "tools", "playbooks", "cases", "runs", "doctor"][Number(event.key) - 1];
        S.navigate(`#/${route}`);
      }
    });
  }

  async function boot() {
    bindTokenGate();
    bindChrome();
    bindKeys();
    S.startStatusLoop();
    window.addEventListener("hashchange", () => S.route());
    window.addEventListener("resize", () => {
      if (window.innerWidth > 900) S.$("#sidebar")?.classList.remove("open");
    });
    window.addEventListener("unhandledrejection", (event) => {
      const message = event.reason?.message || String(event.reason || "");
      if (!message) return;
      if (/web token|401/i.test(message)) return;
      S.toast(message, "err");
    });
    await S.route();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
