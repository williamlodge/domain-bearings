/* Offline shell for Domain Bearings. Only this app's own files are cached;
   lookups always go to the network and are never stored here. */
const CACHE = "bearings-shell-v1";
const SHELL = ["./", "index.html", "manifest.webmanifest", "assets/styles.css", "assets/app.js", "assets/engine.js", "assets/store.js", "assets/demo-data.js", "assets/favicon.svg", "assets/icon-192.png", "assets/icon-512.png"];

self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;   // lookups pass straight through
  // network first so a new deploy shows up at once; fall back to the cached shell when offline
  e.respondWith(fetch(e.request).then((res) => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
    return res;
  }).catch(() => caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || caches.match("index.html"))));
});
