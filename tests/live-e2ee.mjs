'use strict';

import assert from 'node:assert/strict';
import {
  additionalData,
  base64ToBytes,
  bytesToBase64,
  constantTimeEqualBytes,
  canonicalChatId,
  createDeviceKeyEntry,
  createKeyBackup,
  decodeMessagePayload,
  decryptBytes,
  directChatId,
  encodeFilePayload,
  encodeTextPayload,
  encryptBytes,
  exportAesKeyBytes,
  fileAdditionalData,
  importAesKeyBytes,
  randomId,
  restoreKeyBackup,
  unwrapAesKeyBytes,
  wrapAesKeyForDevices,
  wrapRawAesKey
} from '../js/crypto.js';

const apiUrl = (process.env.BACKEND_URL || 'https://api.cdnfolder.ru').replace(/\/+$/, '');
const wsUrl = `${apiUrl.replace(/^http/, 'ws')}/ws`;

async function api(path, { method = 'GET', token = null, body = undefined, form = undefined, raw = false } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  let requestBody;
  if (form) requestBody = form;
  else if (body !== undefined) {
    headers['content-type'] = 'application/json';
    requestBody = JSON.stringify(body);
  }
  const response = await fetch(`${apiUrl}${path}`, { method, headers, body: requestBody });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(`${method} ${path} -> ${response.status}: ${text}`);
  }
  if (raw) return new Uint8Array(await response.arrayBuffer());
  if (response.status === 204) return {};
  const text = await response.text();
  return text ? JSON.parse(text) : {};
}

function connectWs(token) {
  return new Promise((resolve, reject) => {
    const client = { ws: new WebSocket(wsUrl), waiters: [], events: [] };
    const timeout = setTimeout(() => reject(new Error('WS auth timeout')), 8000);
    client.ws.addEventListener('open', () => {
      client.ws.send(JSON.stringify({ type: 'auth', id: `auth-${randomId()}`, payload: { token } }));
    });
    client.ws.addEventListener('message', event => {
      const envelope = JSON.parse(event.data);
      if (envelope.type === 'auth_ok') {
        clearTimeout(timeout);
        client.auth = envelope.payload;
        resolve(client);
      }
      for (let index = client.waiters.length - 1; index >= 0; index -= 1) {
        const waiter = client.waiters[index];
        if (waiter.predicate(envelope)) {
          clearTimeout(waiter.timer);
          client.waiters.splice(index, 1);
          waiter.resolve(envelope);
        }
      }
      client.events.push(envelope);
    });
    client.ws.addEventListener('error', () => reject(new Error('WS error')));
  });
}

function waitWs(client, predicate, description, timeoutMs = 8000) {
  const existing = client.events.find(predicate);
  if (existing) return Promise.resolve(existing);
  return new Promise((resolve, reject) => {
    const waiter = { predicate, resolve };
    waiter.timer = setTimeout(() => reject(new Error(`Timeout waiting for ${description}`)), timeoutMs);
    client.waiters.push(waiter);
  });
}

function sendWs(client, type, payload) {
  const id = `req-${randomId()}`;
  client.ws.send(JSON.stringify({ type, id, payload }));
  return id;
}

async function waitWsResult(client, requestId, successType, description) {
  const envelope = await waitWs(
    client,
    item => item.id === requestId && (item.type === successType || item.type === 'error'),
    description
  );
  if (envelope.type === 'error') {
    throw new Error(`${description} rejected: ${envelope.payload?.code} ${envelope.payload?.message}`);
  }
  return envelope.payload;
}

async function fetchKeys(token, userId) {
  const data = await api(`/users/${encodeURIComponent(userId)}/keys`, { token });
  return data.devices || [];
}

async function encryptedMessagePayload({ chatId, to, sender, recipientUserIds, plaintextBytes, type, clientMsgId }) {
  const aad = additionalData(chatId, clientMsgId, sender.deviceId);
  const encrypted = await encryptBytes(plaintextBytes, aad);
  const devices = [];
  for (const userId of recipientUserIds) devices.push(...await fetchKeys(sender.accessToken, userId));
  const keys = await wrapAesKeyForDevices(encrypted.key, devices);
  return {
    client_msg_id: clientMsgId,
    ...(to ? { to } : { chat_id: canonicalChatId(chatId) }),
    type,
    data: encrypted.data,
    iv: encrypted.iv,
    keys,
    mentions: []
  };
}

async function sendAndConfirm(sender, payload) {
  const requestId = sendWs(sender.wsClient, 'message', payload);
  return waitWsResult(sender.wsClient, requestId, 'message_saved', 'message_saved');
}

async function decryptIncoming(client, payload) {
  const rawKey = await unwrapAesKeyBytes(payload.key, client.privateKey);
  const messageKey = await importAesKeyBytes(rawKey);
  const plaintextBytes = await decryptBytes(
    messageKey,
    payload.data,
    payload.iv,
    additionalData(payload.chat_id, payload.client_msg_id, payload.sender_device_id)
  );
  return decodeMessagePayload(plaintextBytes, payload.type);
}

function makeUserFactory() {
  const suffix = randomId().replaceAll('-', '').slice(0, 10);
  const password = `Amini!${suffix}Zz9`;
  return async usernameSuffix => {
    const username = `it${suffix}${usernameSuffix}`;
    await api('/register', {
      method: 'POST',
      body: { username, password, consent: { accepted: true, policy_version: '1.0' } }
    });
    const login = await api('/login', {
      method: 'POST',
      body: { username, password, device: { name: 'live-e2ee-node' } }
    });
    const keyEntry = await createDeviceKeyEntry(login.device_id);
    const published = await api('/devices', { method: 'POST', token: login.access_token, body: { pubkey: keyEntry.spki } });
    assert.equal(published.fingerprint, keyEntry.fingerprint, 'published fingerprint');
    return {
      username,
      password,
      id: login.user.id,
      accessToken: login.access_token,
      deviceId: login.device_id,
      keyEntry,
      publicKey: keyEntry.publicKey,
      privateKey: null
    };
  };
}

async function hydrateClient(user) {
  const { hydrateDeviceKeyEntry } = await import('../js/crypto.js');
  const hydrated = await hydrateDeviceKeyEntry(user.keyEntry);
  user.privateKey = hydrated.privateKey;
  user.publicKey = hydrated.publicKey;
  user.wsClient = await connectWs(user.accessToken);
  assert.equal(user.wsClient.auth.user_id, user.id, 'WS user_id');
  assert.equal(user.wsClient.auth.device_id, user.deviceId, 'WS device_id');
  return user;
}

const createUser = makeUserFactory();
const alice = await hydrateClient(await createUser('a'));
const bob = await hydrateClient(await createUser('b'));
console.log(`users: ${alice.username}, ${bob.username}`);

const directId = await directChatId(alice.id, bob.id);
const text = `Интеграционный текст ${randomId()}\nвторая строка`;
const directClientMsgId = randomId();
const directPayload = await encryptedMessagePayload({
  chatId: directId,
  to: bob.id,
  sender: alice,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(text),
  type: 'text',
  clientMsgId: directClientMsgId
});
const directSaved = await sendAndConfirm(alice, directPayload);
assert.equal(directSaved.chat_id, directId, 'direct chat id in message_saved');
const duplicateSaved = await sendAndConfirm(alice, directPayload);
assert.equal(duplicateSaved.duplicate, true, 'exact retry must be duplicate');
assert.equal(duplicateSaved.message_id, directSaved.message_id, 'exact retry keeps message_id');
assert.equal(duplicateSaved.seq, directSaved.seq, 'exact retry keeps seq');
const bobIncoming = await waitWs(
  bob.wsClient,
  item => item.type === 'message' && item.payload?.client_msg_id === directClientMsgId,
  'Bob direct message'
);
assert.equal(bobIncoming.payload.sender_device_id, alice.deviceId, 'sender_device_id in delivery');
assert.equal(bobIncoming.payload.data, directPayload.data, 'ciphertext unchanged in delivery');
assert.deepEqual((await decryptIncoming(bob, bobIncoming.payload)).text, text, 'Bob decrypts direct text');

const aliceHistory = await api(`/history?to=${encodeURIComponent(bob.id)}&limit=10`, { token: alice.accessToken });
const aliceItem = aliceHistory.items.find(item => item.client_msg_id === directClientMsgId);
assert.equal(aliceItem?.available, true, 'sender history envelope available');
assert.equal((await decryptIncoming(alice, aliceItem)).text, text, 'Alice decrypts own history');

const reply = `Ответ ${randomId()}`;
const replyClientMsgId = randomId();
const replyPayload = await encryptedMessagePayload({
  chatId: directId,
  to: alice.id,
  sender: bob,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(reply),
  type: 'text',
  clientMsgId: replyClientMsgId
});
await sendAndConfirm(bob, replyPayload);
const aliceIncoming = await waitWs(
  alice.wsClient,
  item => item.type === 'message' && item.payload?.client_msg_id === replyClientMsgId,
  'Alice direct reply'
);
assert.equal((await decryptIncoming(alice, aliceIncoming.payload)).text, reply, 'Alice decrypts reverse direct text');
console.log('direct text A→B and B→A: ok');

const quotePreview = [...text].slice(0, 200).join('');
const quoteReplyTo = {
  message_id: directSaved.message_id,
  sender_id: alice.id,
  kind: 'text',
  preview: quotePreview
};
const quoteText = `Ответ с цитатой ${randomId()}`;
const quoteClientMsgId = randomId();
const quotePayload = await encryptedMessagePayload({
  chatId: directId,
  to: alice.id,
  sender: bob,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(quoteText, quoteReplyTo),
  type: 'text',
  clientMsgId: quoteClientMsgId
});
const quoteSaved = await sendAndConfirm(bob, quotePayload);
assert.equal(quoteSaved.duplicate, false, 'quote reply accepted as new message');
const aliceQuoteIncoming = await waitWs(
  alice.wsClient,
  item => item.type === 'message' && item.payload?.client_msg_id === quoteClientMsgId,
  'Alice quote reply'
);
const decodedQuote = await decryptIncoming(alice, aliceQuoteIncoming.payload);
assert.equal(decodedQuote.text, quoteText, 'quote reply text decrypts');
assert.deepEqual(
  decodedQuote.reply_to,
  { message_id: directSaved.message_id, sender_id: alice.id, kind: 'text', preview: quotePreview },
  'reply_to survives encrypted roundtrip'
);
const chainText = `Ответ на ответ ${randomId()}`;
const chainPayload = await encryptedMessagePayload({
  chatId: directId,
  to: bob.id,
  sender: alice,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(chainText, {
    message_id: quoteSaved.message_id,
    sender_id: bob.id,
    kind: 'text',
    preview: quoteText.slice(0, 200)
  }),
  type: 'text',
  clientMsgId: randomId()
});
await sendAndConfirm(alice, chainPayload);
const bobHistory = await api(`/history?to=${encodeURIComponent(alice.id)}&limit=50`, { token: bob.accessToken });
const chainItem = bobHistory.items.find(item => item.client_msg_id === chainPayload.client_msg_id);
const decodedChain = await decryptIncoming(bob, chainItem);
assert.equal(decodedChain.reply_to?.message_id, quoteSaved.message_id, 'chained reply reference survives history');
const noReplyDecoded = await decryptIncoming(bob, bobHistory.items.find(item => item.client_msg_id === directClientMsgId));
assert.equal(noReplyDecoded.reply_to, undefined, 'plain message has no reply_to');
console.log('quote reply + chained reply: ok');

const filePlaintext = new TextEncoder().encode(`Amini live file\n${randomId()}\n`);
const fileClientMsgId = randomId();
const fileEncryption = await encryptBytes(filePlaintext, fileAdditionalData(directId, fileClientMsgId, alice.deviceId));
const encryptedFileBytes = base64ToBytes(fileEncryption.data);
const form = new FormData();
form.set('chat_id', directId);
form.set('declared_type', 'text/plain');
form.set('file', new Blob([encryptedFileBytes], { type: 'application/octet-stream' }), 'encrypted-blob');
const uploaded = await api('/files', { method: 'POST', token: alice.accessToken, form });
assert.equal(uploaded.size, encryptedFileBytes.length, 'uploaded encrypted file size');
const fileMetadata = {
  v: 1,
  kind: 'file',
  file_id: uploaded.file_id,
  name: 'live-test.txt',
  mime: 'text/plain',
  size: filePlaintext.length,
  file_key: bytesToBase64(await exportAesKeyBytes(fileEncryption.key)),
  file_iv: fileEncryption.iv
};
const filePayload = await encryptedMessagePayload({
  chatId: directId,
  sender: alice,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeFilePayload(fileMetadata),
  type: 'file',
  clientMsgId: fileClientMsgId
});
await sendAndConfirm(alice, filePayload);
const bobFileIncoming = await waitWs(
  bob.wsClient,
  item => item.type === 'message' && item.payload?.client_msg_id === fileClientMsgId,
  'Bob file message'
);
const decodedFile = await decryptIncoming(bob, bobFileIncoming.payload);
assert.equal(decodedFile.file_id, uploaded.file_id, 'file_id in encrypted metadata');
const downloaded = await api(`/files/${encodeURIComponent(uploaded.file_id)}`, { token: bob.accessToken, raw: true });
const downloadedKey = await importAesKeyBytes(base64ToBytes(decodedFile.file_key));
const decryptedFile = await decryptBytes(
  downloadedKey,
  bytesToBase64(downloaded),
  decodedFile.file_iv,
  fileAdditionalData(directId, fileClientMsgId, alice.deviceId)
);
assert.equal(bytesToBase64(decryptedFile), bytesToBase64(filePlaintext), 'Bob decrypts file bytes');
console.log('direct encrypted file: ok');

const group = await api('/groups', {
  method: 'POST',
  token: alice.accessToken,
  body: { name: `e2ee-${randomId().slice(0, 8)}`, member_ids: [bob.id] }
});
const groupText = `Групповое сообщение ${randomId()}`;
const groupClientMsgId = randomId();
const groupPayload = await encryptedMessagePayload({
  chatId: group.chat_id,
  sender: alice,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(groupText),
  type: 'text',
  clientMsgId: groupClientMsgId
});
await sendAndConfirm(alice, groupPayload);
const bobGroupIncoming = await waitWs(
  bob.wsClient,
  item => item.type === 'message' && item.payload?.client_msg_id === groupClientMsgId,
  'Bob group message'
);
assert.equal((await decryptIncoming(bob, bobGroupIncoming.payload)).text, groupText, 'Bob decrypts group text');
console.log('group text: ok');

const backupPassword = `backup-${randomId()}`;
const backupBlob = await createKeyBackup([alice.keyEntry], backupPassword, alice.id, alice.deviceId);
await api(`/devices/${encodeURIComponent(alice.deviceId)}/key-backup`, {
  method: 'PUT',
  token: alice.accessToken,
  body: { encrypted_blob: backupBlob }
});
const backups = await api('/me/key-backups', { token: alice.accessToken });
const backup = backups.items.find(item => item.device_id === alice.deviceId);
assert.ok(backup, 'backup listed');
const restored = await restoreKeyBackup(backup.encrypted_blob, backupPassword, alice.id, alice.deviceId);
assert.equal(restored[0].fingerprint, alice.keyEntry.fingerprint, 'live backup restores same key');
console.log('live key backup: ok');

const aliceSecondLogin = await api('/login', {
  method: 'POST',
  body: { username: alice.username, password: alice.password, device: { name: 'live-e2ee-node-a2' } }
});
const aliceSecondEntry = await createDeviceKeyEntry(aliceSecondLogin.device_id);
const aliceSecondPublished = await api('/devices', {
  method: 'POST',
  token: aliceSecondLogin.access_token,
  body: { pubkey: aliceSecondEntry.spki }
});
assert.equal(aliceSecondPublished.fingerprint, aliceSecondEntry.fingerprint, 'second device fingerprint');
const { hydrateDeviceKeyEntry: hydrateSecondDevice } = await import('../js/crypto.js');
const aliceSecond = await hydrateSecondDevice(aliceSecondEntry);
aliceSecond.accessToken = aliceSecondLogin.access_token;
aliceSecond.deviceId = aliceSecondLogin.device_id;
aliceSecond.userId = alice.id;

const recoveryProgress = new URLSearchParams({ source_device_id: alice.deviceId, after_seq: '0', limit: '100' });
const recoveryPage = await api(`/history/recovery?${recoveryProgress}`, { token: aliceSecondLogin.access_token });
assert.equal(recoveryPage.target_device_id, aliceSecond.deviceId, 'recovery target device');
assert.equal(recoveryPage.target_fingerprint, aliceSecond.fingerprint, 'recovery target fingerprint');
assert.ok(recoveryPage.items.length >= 4, `expected recovery items, got ${recoveryPage.items.length}`);
const recoveryKeys = [];
for (const item of recoveryPage.items) {
  const rawKey = await unwrapAesKeyBytes(item.key, alice.privateKey);
  const messageKey = await importAesKeyBytes(rawKey);
  const plaintextBytes = await decryptBytes(
    messageKey,
    item.data,
    item.iv,
    additionalData(item.chat_id, item.client_msg_id, item.sender_device_id)
  );
  decodeMessagePayload(plaintextBytes, item.type);
  const wrapped = await wrapRawAesKey(rawKey, {
    device_id: aliceSecond.deviceId,
    publicKey: aliceSecond.publicKey
  });
  const verified = await unwrapAesKeyBytes(wrapped.key, aliceSecond.privateKey);
  assert.ok(constantTimeEqualBytes(verified, rawKey), 'local recovery envelope verification');
  recoveryKeys.push({ message_id: item.message_id, key: wrapped.key });
}
const recoveryResult = await api('/history/recovery', {
  method: 'POST',
  token: aliceSecondLogin.access_token,
  body: {
    source_device_id: alice.deviceId,
    target_fingerprint: aliceSecond.fingerprint,
    keys: recoveryKeys
  }
});
assert.equal(recoveryResult.accepted, recoveryKeys.length, 'recovery accepted count');
const aliceSecondHistory = await api(`/history?to=${encodeURIComponent(bob.id)}&limit=20`, { token: aliceSecondLogin.access_token });
const recoveredDirect = aliceSecondHistory.items.find(item => item.client_msg_id === directClientMsgId);
assert.equal(recoveredDirect?.available, true, 'recovered message available on second device');
assert.equal((await decryptIncoming({ privateKey: aliceSecond.privateKey }, recoveredDirect)).text, text, 'second device decrypts recovered direct text');
console.log('history recovery to second device: ok');

const syncText = `Offline sync ${randomId()}`;
const syncClientMsgId = randomId();
const syncPayload = await encryptedMessagePayload({
  chatId: directId,
  sender: bob,
  recipientUserIds: [alice.id, bob.id],
  plaintextBytes: encodeTextPayload(syncText),
  type: 'text',
  clientMsgId: syncClientMsgId
});
await sendAndConfirm(bob, syncPayload);
const syncPage = await api('/sync?since_seq=0&limit=500', { token: aliceSecondLogin.access_token });
const syncEvent = syncPage.events.find(event =>
  event.type === 'message' && event.payload?.client_msg_id === syncClientMsgId
);
assert.ok(syncEvent, 'offline message present in device sync journal');
assert.equal((await decryptIncoming(aliceSecond, syncEvent.payload)).text, syncText, 'second device decrypts offline sync message');
console.log('offline /sync message: ok');

alice.wsClient.ws.close();
bob.wsClient.ws.close();
console.log(`live E2EE integration against ${apiUrl}: ok`);
