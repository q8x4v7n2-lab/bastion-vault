'use strict';
const ROOT = new URL('./', self.registration.scope);
const PREFIX = 'bastion-shell/' + encodeURIComponent(ROOT.href) + '/';
const CACHE=PREFIX+'emerald21-9d564fb1de9247988826';
const files = [
  [
    "index.html",
    "sha384-2CG/RhaUrkeGKTRMPJa8OxYAy8Oxd+9XZZbmy7cxQKEFJ5alJMwjxkt6m2q8aUJj"
  ],
  [
    "styles.css?v=210e1",
    "sha384-lbV5zPHZB/Co92o1r4UGO2DIWKCIhktwwVTe78mhSqWxWP5o621isulE0CSfbKJ0"
  ],
  [
    "qr-clean.js?v=210e1",
    "sha384-cp5nixUzmo5NtojWw0v+qABZdsLzvVaQeZzGNchuARElrNSdEAwSnCYRVkdMO2SN"
  ],
  [
    "qr-encode.js?v=210e1",
    "sha384-WaAD2n6jbmPNLFfehr5R1r9mCVNbK4ItY1vYBGItUzaZya8Crhbr7gywd5c5nfy5"
  ],
  [
    "locales.js?v=210e1",
    "sha384-6otPVTYA3AnaU6IXvixHaQ9NMcR1bBmHML6+mtqk9PWqryaQqmLWe8obDDWQnO2k"
  ],
  [
    "app.js?v=210e1",
    "sha384-s6imzTKodnNoPMwCR+Jqlsv7bwGfba9YJJ1czJHetL5mIR9vEXQS02qh3qdD5j83"
  ],
  [
    "vault-worker.js?v=210e1",
    "sha384-FL4ofPHjeWVyd0SYt6CkLMdS5RH7sB4o2Q4sEE4pf4aXtq8wWIhNxLtO2pWT/Clq"
  ],
  [
    "manifest.webmanifest",
    "sha384-U6K4lW1RWhHB0sETZjTAEtGQy6G9xpFllRzQuSRAdDQpq+O7jS/mRINyfdHxtvrQ"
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
  ],
  [
    "mascot.js?v=210e1",
    "sha384-WvAksISspFY2NTDcDF652nAwXHKD1V2n+R+DSwd3g95jdrHPqS5iifnldcsj+oA8"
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
