/* Saved reports. Kept in this browser only (localStorage); nothing is uploaded. */
(function () {
  "use strict";
  const KEY = "bearings.reports.v1";
  const MAX = 40;
  let memory = [];          // fallback when storage is unavailable (private windows, blocked site data)
  let persistent = true;

  function read() {
    try {
      const raw = localStorage.getItem(KEY);
      const list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch (_) { persistent = false; return memory; }
  }

  function write(list) {
    memory = list;
    for (let keep = list.length; keep >= 0; keep--) {
      try { localStorage.setItem(KEY, JSON.stringify(list.slice(0, keep))); persistent = true; return keep === list.length; }
      catch (_) { /* over quota or blocked: drop the oldest and retry */ }
    }
    persistent = false;
    return false;
  }

  window.Store = {
    all: () => read(),
    get: (id) => read().find((r) => r.id === id) || null,
    /* the most recent saved report for a domain, older than `beforeIso` */
    previous: (domain, beforeIso) => read().find((r) => r.domain === domain && r.generatedAt < beforeIso) || null,
    save(report) {
      const list = [report].concat(read().filter((r) => r.id !== report.id)).slice(0, MAX);
      return write(list);
    },
    remove(id) { write(read().filter((r) => r.id !== id)); },
    clear() { write([]); },
    isPersistent: () => { read(); return persistent; }
  };
})();
