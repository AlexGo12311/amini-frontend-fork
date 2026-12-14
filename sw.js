'use strict';

self.addEventListener('push', event => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = { body: event.data ? event.data.text() : '' };
  }
  const tag = data.tag ||
    (data.message_id ? `amini-msg:${data.message_id}` : `amini-chat:${data.chat_id || 'message'}`);
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    if (clients.length) {
      for (const client of clients) {
        client.postMessage({ type: 'push-notification', payload: data });
      }
      return;
    }
    await self.registration.showNotification(data.title || 'Amini', {
      body: data.body || data.title || 'Новое сообщение',
      tag,
      data: { url: '/', chatId: data.chat_id || null }
    });
  })());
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
