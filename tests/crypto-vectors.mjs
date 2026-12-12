'use strict';

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPrivateKey } from 'node:crypto';
import {
  additionalData,
  additionalDataString,
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  constantTimeEqualBytes,
  createDeviceKeyEntry,
  createKeyBackup,
  decodeMessagePayload,
  decryptBytes,
  directChatId,
  encodeFilePayload,
  encodeTextPayload,
  encryptBytesWithIv,
  fileAdditionalData,
  importAesKeyBytes,
  importPrivateKey,
  importPublicKey,
  packKeyBackupPayload,
  randomId,
  restoreKeyBackup,
  sha256HexBytes,
  spkiFromPkcs8,
  unwrapAesKeyBytes,
  utf8ToBytes,
  wrapRawAesKey
} from '../js/crypto.js';

const vectors = JSON.parse(readFileSync(new URL('./e2ee-vectors.json', import.meta.url), 'utf8'));
const testKeyPem = readFileSync(new URL('./testRSA2048.pem', import.meta.url), 'utf8');
const testPkcs8 = new Uint8Array(createPrivateKey(testKeyPem).export({ format: 'der', type: 'pkcs8' }));
const testPrivateKey = await importPrivateKey(bytesToBase64(testPkcs8));
const testPublicKey = await importPublicKey(vectors.recipient.pubkey);
const testSpki = spkiFromPkcs8(testPkcs8);
assert.equal(await sha256HexBytes(testSpki), vectors.recipient.fingerprint, 'RSA SPKI fingerprint');

function mutateHexIdentifier(value) {
  return `${value[0] === 'a' ? 'b' : 'a'}${value.slice(1)}`;
}

for (const vector of vectors.vectors) {
  const message = vector.message;
  if (vector.name === 'direct-text') {
    assert.equal(await directChatId(message.sender_id, vectors.recipient.user_id), message.chat_id, 'direct chat_id');
    assert.equal(await directChatId(vectors.recipient.user_id, message.sender_id), message.chat_id, 'reverse direct chat_id');
  }

  assert.equal(
    additionalDataString(message.chat_id, message.client_msg_id, message.sender_device_id),
    vector.aad_utf8,
    `${vector.name} AAD`
  );

  const payload = JSON.parse(vector.plaintext_utf8);
  const encodedPayload = payload.kind === 'text' ? encodeTextPayload(payload.text) : encodeFilePayload(payload);
  assert.equal(bytesToUtf8(encodedPayload), vector.plaintext_utf8, `${vector.name} plaintext serialization`);
  assert.deepEqual(decodeMessagePayload(encodedPayload, message.type), payload, `${vector.name} payload decoder`);

  const aesKeyBytes = base64ToBytes(vector.aes_key_base64);
  const aesKey = await importAesKeyBytes(aesKeyBytes);
  const encrypted = await encryptBytesWithIv(encodedPayload, utf8ToBytes(vector.aad_utf8), aesKey, base64ToBytes(message.iv));
  assert.equal(encrypted.data, message.data, `${vector.name} AES-GCM ciphertext`);
  const decrypted = await decryptBytes(aesKey, message.data, message.iv, utf8ToBytes(vector.aad_utf8));
  assert.equal(bytesToUtf8(decrypted), vector.plaintext_utf8, `${vector.name} AES-GCM decrypt`);

  const unwrapped = await unwrapAesKeyBytes(message.key, testPrivateKey);
  assert.ok(constantTimeEqualBytes(unwrapped, aesKeyBytes), `${vector.name} RSA-OAEP unwrap`);
  const wrappedAgain = await wrapRawAesKey(aesKeyBytes, { device_id: vectors.recipient.device_id, publicKey: testPublicKey });
  const unwrappedAgain = await unwrapAesKeyBytes(wrappedAgain.key, testPrivateKey);
  assert.ok(constantTimeEqualBytes(unwrappedAgain, aesKeyBytes), `${vector.name} RSA-OAEP rewrap round-trip`);
  assert.equal(base64ToBytes(wrappedAgain.key).length, 256, `${vector.name} RSA-2048 envelope size`);

  const tampered = base64ToBytes(message.data);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(
    decryptBytes(aesKey, bytesToBase64(tampered), message.iv, utf8ToBytes(vector.aad_utf8)),
    `${vector.name} GCM tag tampering must fail`
  );
  await assert.rejects(
    decryptBytes(aesKey, message.data, message.iv, utf8ToBytes(`${vector.aad_utf8}x`)),
    `${vector.name} wrong AAD must fail`
  );
  await assert.rejects(
    decryptBytes(aesKey, message.data, message.iv, new Uint8Array()),
    `${vector.name} missing AAD must fail`
  );
  for (const [field, mutated] of [
    ['chat_id', mutateHexIdentifier(message.chat_id)],
    ['client_msg_id', mutateHexIdentifier(message.client_msg_id)],
    ['sender_device_id', mutateHexIdentifier(message.sender_device_id)]
  ]) {
    const wrongAad = additionalData(
      field === 'chat_id' ? mutated : message.chat_id,
      field === 'client_msg_id' ? mutated : message.client_msg_id,
      field === 'sender_device_id' ? mutated : message.sender_device_id
    );
    await assert.rejects(
      decryptBytes(aesKey, message.data, message.iv, wrongAad),
      `${vector.name} mutated ${field} must fail`
    );
  }

  if (vector.file) {
    const fileKey = await importAesKeyBytes(base64ToBytes(payload.file_key));
    const fileBytes = await decryptBytes(
      fileKey,
      vector.file.blob_base64,
      payload.file_iv,
      fileAdditionalData(message.chat_id, message.client_msg_id, message.sender_device_id)
    );
    assert.equal(bytesToBase64(fileBytes), vector.file.plaintext_base64, 'file blob decrypt');
  }
}

const wrongRsaEntry = await createDeviceKeyEntry(randomId());
const wrongRsaPrivate = await importPrivateKey(wrongRsaEntry.pkcs8);
for (const vector of vectors.vectors) {
  await assert.rejects(
    unwrapAesKeyBytes(vector.message.key, wrongRsaPrivate),
    `${vector.name} wrong RSA private key must fail`
  );
}

const rsa3072Pair = await crypto.subtle.generateKey(
  { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true,
  ['encrypt', 'decrypt']
);
const rsa3072Spki = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('spki', rsa3072Pair.publicKey)));
const rsa3072Pkcs8 = bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsa3072Pair.privateKey)));
const rsa3072ImportedPublic = await importPublicKey(rsa3072Spki);
const rsa3072ImportedPrivate = await importPrivateKey(rsa3072Pkcs8);
const rsa3072RawKey = crypto.getRandomValues(new Uint8Array(32));
const rsa3072DeviceId = randomId();
const rsa3072Wrapped = await wrapRawAesKey(rsa3072RawKey, { device_id: rsa3072DeviceId, publicKey: rsa3072ImportedPublic });
assert.equal(base64ToBytes(rsa3072Wrapped.key).length, 384, 'RSA-3072 envelope size');
const rsa3072Unwrapped = await unwrapAesKeyBytes(rsa3072Wrapped.key, rsa3072ImportedPrivate);
assert.ok(constantTimeEqualBytes(rsa3072Unwrapped, rsa3072RawKey), 'RSA-3072 OAEP round-trip');

const backupSalt = new Uint8Array([...Array(16).keys()]);
const backupIv = new Uint8Array([...Array(12).keys()].map(value => value + 16));
const backupUser = '11111111-1111-4111-8111-111111111111';
const backupDevice = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const backupVector = await packKeyBackupPayload(utf8ToBytes('test'), 'test-only', backupUser, backupDevice, backupSalt, backupIv);
assert.equal(
  backupVector,
  'AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhtJj35d18JLkvlMcetDBGMUAJwT0w==',
  'amini-key-backup-1 packing vector'
);

const backupUserId = randomId();
const backupDeviceId = randomId();
const deviceEntry = await createDeviceKeyEntry(backupDeviceId);
const backupBlob = await createKeyBackup([deviceEntry], 'correct horse battery staple', backupUserId, backupDeviceId);
const restoredEntries = await restoreKeyBackup(backupBlob, 'correct horse battery staple', backupUserId, backupDeviceId);
assert.equal(restoredEntries.length, 1, 'backup round-trip entry count');
assert.equal(restoredEntries[0].fingerprint, deviceEntry.fingerprint, 'backup round-trip fingerprint');
assert.equal(restoredEntries[0].spki, deviceEntry.spki, 'backup round-trip SPKI');
await assert.rejects(
  restoreKeyBackup(backupBlob, 'wrong password', backupUserId, backupDeviceId),
  'wrong backup password must fail'
);

assert.throws(() => decodeMessagePayload(utf8ToBytes('plain text'), 'text'), 'raw plaintext is not a valid message payload');
console.log('crypto vectors: ok');
