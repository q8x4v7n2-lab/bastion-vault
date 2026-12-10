'use strict';
const ROOT = new URL('./', self.registration.scope);
const PREFIX = 'bastion-shell/' + encodeURIComponent(ROOT.href) + '/';
const CACHE=PREFIX+'emerald22-a2f9c782793b3cc71ae2';
const files = [
  [
    "index.html",
    "sha384-ja2RHfgGhUaWlaC2CSGk9vxSfyX3M57zYQRAYzBDmy0DWhPOQK8yFpxCABAQDyr3"
  ],
  [
    "styles.css?v=220e1",
    "sha384-g7gPve6VE3aJACgOxoGxe5o76RLhEqrEHV4evNr2dqiIzQ4+sh9l8SQhp5zyYRwY"
  ],
  [
    "qr-clean.js?v=220e1",
    "sha384-cp5nixUzmo5NtojWw0v+qABZdsLzvVaQeZzGNchuARElrNSdEAwSnCYRVkdMO2SN"
  ],
  [
    "qr-encode.js?v=220e1",
    "sha384-WaAD2n6jbmPNLFfehr5R1r9mCVNbK4ItY1vYBGItUzaZya8Crhbr7gywd5c5nfy5"
  ],
  [
    "locales.js?v=220e1",
    "sha384-6otPVTYA3AnaU6IXvixHaQ9NMcR1bBmHML6+mtqk9PWqryaQqmLWe8obDDWQnO2k"
  ],
  [
    "app.js?v=220e1",
    "sha384-8ySlOkjy+tAVH2VuCnddbfw8/98cnclxKZ68wKOxydFBC7H8IodRYsYg4QXz6K/9"
  ],
  [
    "vault-worker.js?v=220e1",
    "sha384-FL4ofPHjeWVyd0SYt6CkLMdS5RH7sB4o2Q4sEE4pf4aXtq8wWIhNxLtO2pWT/Clq"
  ],
  [
    "manifest.webmanifest",
    "sha384-yAvEzDj3wTDQjTbxBvkBCaer1MJhCIPQJoK9lHaF+6x3yHXHxhjf/y2Iu655otAv"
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
    "mascot.js?v=220e1",
    "sha384-WvAksISspFY2NTDcDF652nAwXHKD1V2n+R+DSwd3g95jdrHPqS5iifnldcsj+oA8"
  ],
  [
    "deadline-parse.js?v=220e1",
    "sha384-z9cQzi2/kmeDhVSt1RnZg9m80UcbYcAUUHLIJG5S588ggvU4TGqERe2tSd+P2OPS"
  ],
  [
    "deadline-ocr.js?v=220e1",
    "sha384-OWOrDzr9xbpAFFvKOLWbhn4nA8bABaR1wbQJ1cw/XNt2FOJJUgE+D9PCA+13Y2Z6"
  ],
  [
    "deadline-apple.js?v=220e1",
    "sha384-zjn5RVm9aQxZEPvfWmQ8ta5ylp6osAq7SVKbYvj244bn7EglcCIytCPwG0vSjPbE"
  ],
  [
    "ocr/worker.min.js",
    "sha384-iUyp1FxLBc4DYaSwxT1/G6elMdSh3vvQffNSmMiySoXDpk2XfS9ZcM4RjPSiqiw3"
  ],
  [
    "ocr/eng.traineddata.gz",
    "sha384-iDo9sKPRBjQ/JzH0vC2Qs5jWJ9YuThA/Lr/6McJBJh7bvdUOgonzzKAKfOQVOtvj"
  ],
  [
    "ocr/rus.traineddata.gz",
    "sha384-3svMnTIaaeO2a20JTggbDeh+nlE6tHEY/TXRXvNXm8y0szKPPDi6+iMXn2VVXjKp"
  ],
  [
    "ocr/tesseract-core-lstm.js",
    "sha384-c1ZBkMYRInNWU6sOqrfVWlEuuJOXK4ha+JrOBZOLcXsXVFK8iIJv3m2ixDxpPuw5"
  ],
  [
    "ocr/tesseract-core-lstm.wasm",
    "sha384-UJXcn8yiUZXeCWBODFrZcuAbFTskm4qfn/NdIW2g5eHkaepJU1r8qRpIRhKCZD5w"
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
