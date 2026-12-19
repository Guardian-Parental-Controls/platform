// GUARDIAN_VERSION is injected by /sw.js so an upgrade changes the worker bytes.
const CACHE_PREFIX = 'guardian-shell-';
const CACHE_NAME = `${CACHE_PREFIX}${GUARDIAN_VERSION}`;
const SHELL_ASSETS = [
  '/static/css/style.css',
  '/static/css/guardian-wizard.css',
  '/static/css/guardian-routine.css',
  '/static/js/theme.js',
  '/static/js/spa-router.js',
  '/static/js/pwa-install.js',
  '/static/manifest.webmanifest',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png',
  '/static/icons/apple-touch-icon.png',
  '/static/icons/maskable-512.png',
];

self.addEventListener('install', (event) => {
  const requests = SHELL_ASSETS.map((asset) => new Request(
    `${asset}?v=${encodeURIComponent(GUARDIAN_VERSION)}`,
    { cache: 'reload' },
  ));
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(requests)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((key) =>
        key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME,
      ).map((key) => caches.delete(key))),
    ).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  // Never cache authenticated pages, API data, or SPA fragments.
  if (url.origin !== self.location.origin
      || event.request.method !== 'GET'
      || !url.pathname.startsWith('/static/')) {
    return;
  }

  event.respondWith((async () => {
    const cache = await caches.open(CACHE_NAME);
    if (!url.pathname.endsWith('.js')) {
      const cached = await cache.match(event.request);
      if (cached) {
        return cached;
      }
    }
    try {
      // A miss must also revalidate the browser's separate HTTP cache.
      const response = await fetch(event.request, { cache: 'no-cache' });
      if (response.ok) {
        // Keep cache failures from turning a successful asset load into an error.
        event.waitUntil(cache.put(event.request, response.clone()).catch(() => {}));
      }
      return response;
    } catch (error) {
      if (url.pathname.endsWith('.js')) {
        const cached = await cache.match(event.request);
        if (cached) {
          return cached;
        }
      }
      throw error;
    }
  })());
});
