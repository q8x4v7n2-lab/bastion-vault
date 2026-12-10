'use strict';
const ROOT = new URL('./', self.registration.scope);
const PREFIX = 'bastion-shell/' + encodeURIComponent(ROOT.href) + '/';
const CACHE=PREFIX+'emerald-ed5f1ccefa0f6c4b5765';
const files = [
  [
    "index.html",
    "sha384-w+7xrXq+wKGyme9YX3w771GLtjPJ4T95JlZQ0711YGoHImW4VGlMaMKhD4rnduON"
  ],
  [
    "styles.css?v=200e1",
    "sha384-kG3CDPniQTAQgE0jFLoBbHsTzOfvX0GnteIIzlXnliglaqCFEpYYYvnXdri8rnPL"
  ],
  [
    "qr-clean.js?v=200e1",
    "sha384-cp5nixUzmo5NtojWw0v+qABZdsLzvVaQeZzGNchuARElrNSdEAwSnCYRVkdMO2SN"
  ],
  [
    "qr-encode.js?v=200e1",
    "sha384-WaAD2n6jbmPNLFfehr5R1r9mCVNbK4ItY1vYBGItUzaZya8Crhbr7gywd5c5nfy5"
  ],
  [
    "locales.js?v=200e1",
    "sha384-6otPVTYA3AnaU6IXvixHaQ9NMcR1bBmHML6+mtqk9PWqryaQqmLWe8obDDWQnO2k"
  ],
  [
    "app.js?v=200e1",
    "sha384-3F7O0Xnxj/1B4WEikD6ftWXkRcUlYnESIrWJugBQXqjjI3nOGLCprLnslT4FNgzM"
  ],
  [
    "vault-worker.js?v=200e1",
    "sha384-0YNGdYvy9CsrVQjwI7uzc8kyInlwycBtyC3B4BRN6ObQVd678PSvhYFcrftlMQUl"
  ],
  [
    "manifest.webmanifest",
    "sha384-ArE+AbsJKH+tmXz4dbQlZ9btIWfwufHqn3r7h0UzjqNnP5WBmxLo2y6Bm2uu6/4P"
  ],
  [
    "icon-192.png",
    "sha384-MVVbItRWVcmfiDzkPgaF8DnTNY3C5HnMMKwwQG4NurxBFFMNE5Rr6+Pkt1xH2R2l"
  ],
  [
    "icon-512.png",
    "sha384-8bPOQLRbPJ/jURMDM9gb3WlGH3iA2AV01sFPTABllYVZt8hK1/4tB6I7MWYCUSwU"
  ],
  [
    "shield.svg",
    "sha384-3gO44p3l2HrSYHJq+P5WUSFya1rhbxkbCvRPHAH9IfEl4NIl+8Ux5Wb76lJsnghE"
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
