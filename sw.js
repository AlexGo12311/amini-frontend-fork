'use strict';

self.addEventListener('push', event => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = { body: event.data ? event.data.text() : '' };
  }
  event.waitUntil(self.registration.showNotification(data.title || 'Amini', {
    body: data.body || 'Новое сообщение',
    tag: data.tag || 'amini-message',
    data: { url: '/' }
  }));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (clients.length) {
      await clients[0].focus();
      return;
    }
    await self.clients.openWindow(event.notification.data?.url || '/');
  })());
});
