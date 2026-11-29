'use strict';
const ROOT = new URL('./', self.registration.scope);
const PREFIX = 'bastion-shell/' + encodeURIComponent(ROOT.href) + '/';
const CACHE = PREFIX + '1.0.0-rc.1-'+'54752ecca16417';
const files = [
  [
    "index.html",
    "sha384-2v0hpMUmFXv3ydHLdAfEm+Jr8z2R7gwqyf+PU0EJzD05ZEIzsdMjH9NYGlJIPMDH"
  ],
  [
    "styles.css?v=100rc1",
    "sha384-t85h4AXcKXql6kqtrdmlQjoNMhFQY9GPucBa58iz4bZgDmmhTolW1GCWn//FQzvT"
  ],
  [
    "qr-clean.js?v=100rc1",
    "sha384-cp5nixUzmo5NtojWw0v+qABZdsLzvVaQeZzGNchuARElrNSdEAwSnCYRVkdMO2SN"
  ],
  [
    "qr-encode.js?v=100rc1",
    "sha384-WaAD2n6jbmPNLFfehr5R1r9mCVNbK4ItY1vYBGItUzaZya8Crhbr7gywd5c5nfy5"
  ],
  [
    "locales.js?v=100rc1",
    "sha384-6otPVTYA3AnaU6IXvixHaQ9NMcR1bBmHML6+mtqk9PWqryaQqmLWe8obDDWQnO2k"
  ],
  [
    "app.js?v=100rc1",
    "sha384-o1YotA5Z4I1m4oPRXNk0F6DWZcA5gQybQYFn9s9seAjbhVJFFfqKPvt8cGsvn7fB"
  ],
  [
    "manifest.webmanifest",
    "sha384-bczlXiSWSX4Oh2nl778H9gE/EZyPHMwWFJa3kplGfTbAbffVvS7Vuvwq4ZINBIj1"
  ],
  [
    "icon-192.png",
    "sha384-Zh9L2zlbXCgHIiGYe9clM3rlJaEk9bJktTrC9w6mw9onm/kVuCIodV/Pa/e2BPhh"
  ],
  [
    "icon-512.png",
    "sha384-Da7IxFglfI4KpHnw0bFpHMMHfV8D/PKqnQ2VtQRaWMZkMHDvYCSqTmsgZMhXAPLp"
  ],
  [
    "shield.svg",
    "sha384-uDcUUtoM+ybDhrNi4AxhO4/wvWcCKk77dOPCxDyz1vMKxVoWr8vg0WNw7zBtCCEr"
  ]
];
const shell = new Map(files.map(([name, integrity]) => [new URL(name, ROOT).href, integrity]));
const indexURL = new URL('index.html', ROOT).href;
function publicRequest(url) {
  return new Request(url, {cache:'reload', credentials:'omit', redirect:'error', integrity:shell.get(url)});
}
self.addEventListener('install', event => {
  // addAll commits one batch. A missing or changed file fails the install and keeps the active shell.
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll([...shell.keys()].map(publicRequest));
  })());
});
self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith(PREFIX) && name !== CACHE) await caches.delete(name);
      if (/^bastion-shell-v\d+$/.test(name)) {
        // Older releases shared one cache across scopes. Remove this installation's direct files only.
        const legacy = await caches.open(name);
        for (const request of await legacy.keys()) {
          const url = new URL(request.url);
          if (url.origin === ROOT.origin && new URL('./', url).pathname === ROOT.pathname) await legacy.delete(request);
        }
        if (!(await legacy.keys()).length) await caches.delete(name);
      }
    }
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== ROOT.origin) return;
  const home = request.mode === 'navigate' && (url.pathname === ROOT.pathname || url.pathname === new URL(indexURL).pathname);
  const target = home ? indexURL : url.href;
  if (!shell.has(target)) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(target);
    if (cached) return cached;
    const response = await fetch(publicRequest(target));
    if (response.ok) await cache.put(target, response.clone());
    return response;
  })());
});
