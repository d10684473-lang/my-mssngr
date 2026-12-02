self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', e => {
  let d = {};
  try { d = e.data.json(); } catch (_) {}
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (wins.some(w => w.visibilityState === 'visible')) return; // сайт открыт перед глазами — уведомление не нужно
    const call = d.kind === 'call';
    await self.registration.showNotification(d.title || 'Ramplez', {
      body: d.body || '',
      icon: '/static/icon.png',
      badge: '/static/icon.png',
      tag: d.tag || 'msg',
      renotify: true,
      requireInteraction: call,
      vibrate: call ? [300, 150, 300, 150, 300] : [120],
      data: { url: d.url || '/' }
    });
  })());
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) {
      if ('focus' in w) { await w.focus(); w.postMessage({ open: url }); return; }
    }
    await self.clients.openWindow(url);
  })());
});
