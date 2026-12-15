'use strict';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const fatalTextDecoder = new TextDecoder('utf-8', { fatal: true });

const RSA_ENCRYPTION_OID = new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
const AES_KEY_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
export const MAX_TEXT_CODEPOINTS = 4000;
export const MAX_MESSAGE_PLAINTEXT_BYTES = 16368;
export const BACKUP_ITERATIONS = 600000;

export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let index = 0; index < bytes.length; index += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
  }
  return btoa(binary);
}

export function bufferToBase64(buffer) {
  return bytesToBase64(new Uint8Array(buffer));
}

export function base64ToBytes(value) {
  const text = String(value || '');
  if (text === '') return new Uint8Array();
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) {
    throw new Error('Некорректный стандартный Base64');
  }
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export function utf8ToBytes(value) {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

export function utf8ToBytesFatal(bytes) {
  return fatalTextDecoder.decode(bytes);
}

export function concatBytes(...parts) {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function randomId() {
  if (crypto.randomUUID) return crypto.randomUUID().toLowerCase();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function canonicalUuid(value, field = 'UUID') {
  const text = String(value || '').trim().toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(text)) {
    throw new Error(`${field} должен быть каноническим UUID`);
  }
  return text;
}

export function canonicalChatId(value) {
  const text = String(value || '').trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(text)) return text;
  return canonicalUuid(text, 'chat_id');
}

export async function sha256HexBytes(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export async function sha256HexText(value) {
  return sha256HexBytes(utf8ToBytes(value));
}

export async function directChatId(firstUserId, secondUserId) {
  const first = canonicalUuid(firstUserId, 'user_id');
  const second = canonicalUuid(secondUserId, 'user_id');
  const [lower, higher] = first <= second ? [first, second] : [second, first];
  return sha256HexText(`${lower}:${higher}`);
}

export function additionalDataString(chatId, clientMsgId, senderDeviceId) {
  const normalizedChatId = canonicalChatId(chatId);
  const normalizedClientMsgId = canonicalUuid(clientMsgId, 'client_msg_id');
  const normalizedSenderDeviceId = canonicalUuid(senderDeviceId, 'sender_device_id');
  return `${normalizedChatId}:${normalizedClientMsgId}:${normalizedSenderDeviceId}`;
}

export function additionalData(chatId, clientMsgId, senderDeviceId) {
  return utf8ToBytes(additionalDataString(chatId, clientMsgId, senderDeviceId));
}

export function fileAdditionalData(chatId, clientMsgId, senderDeviceId) {
  return utf8ToBytes(`file:${additionalDataString(chatId, clientMsgId, senderDeviceId)}`);
}

function readDerLength(bytes, offset) {
  if (offset >= bytes.length) throw new Error('Повреждённая DER-структура ключа');
  const first = bytes[offset];
  if (first < 0x80) return { length: first, offset: offset + 1 };
  const count = first & 0x7f;
  if (!count || count > 4) throw new Error('Неподдерживаемая DER-длина ключа');
  if (offset + 1 + count > bytes.length) throw new Error('Повреждённая DER-структура ключа');
  let length = 0;
  for (let index = 0; index < count; index += 1) length = (length << 8) | bytes[offset + 1 + index];
  return { length, offset: offset + 1 + count };
}

function readDerElement(bytes, offset) {
  if (offset >= bytes.length) throw new Error('Повреждённая DER-структура ключа');
  const tag = bytes[offset];
  if ((tag & 0x1f) === 0x1f) throw new Error('Неподдерживаемый DER-тег ключа');
  const lengthInfo = readDerLength(bytes, offset + 1);
  const end = lengthInfo.offset + lengthInfo.length;
  if (end > bytes.length) throw new Error('Повреждённая DER-структура ключа');
  return {
    tag,
    contentStart: lengthInfo.offset,
    contentEnd: end,
    content: bytes.subarray(lengthInfo.offset, end),
    next: end,
    end
  };
}

function expectDerElement(bytes, offset, expectedTag, boundary = bytes.length) {
  const element = readDerElement(bytes, offset);
  if (element.tag !== expectedTag || element.end > boundary) throw new Error('Неожиданная DER-структура ключа');
  return element;
}

function sameBytes(first, second) {
  if (first.length !== second.length) return false;
  let difference = 0;
  for (let index = 0; index < first.length; index += 1) difference |= first[index] ^ second[index];
  return difference === 0;
}

function stripIntegerBytes(bytes) {
  let offset = 0;
  while (offset + 1 < bytes.length && bytes[offset] === 0) offset += 1;
  return bytes.subarray(offset);
}

function modulusBitLength(modulus) {
  if (!modulus.length || modulus[0] === 0) throw new Error('Некорректный RSA modulus');
  const leadingZeroBits = Math.clz32(modulus[0]) - 24;
  return (modulus.length - 1) * 8 + (8 - leadingZeroBits);
}

export function parseRsaSpki(spkiBytes) {
  const bytes = spkiBytes instanceof Uint8Array ? spkiBytes : new Uint8Array(spkiBytes);
  const top = expectDerElement(bytes, 0, 0x30);
  if (top.end !== bytes.length) throw new Error('Лишние байты после SPKI');
  const algorithm = expectDerElement(bytes, top.contentStart, 0x30, top.contentEnd);
  const oid = expectDerElement(bytes, algorithm.contentStart, 0x06, algorithm.contentEnd);
  if (!sameBytes(oid.content, RSA_ENCRYPTION_OID)) throw new Error('Публичный ключ не является RSA SPKI');
  if (oid.next >= algorithm.contentEnd) throw new Error('RSA SPKI должен содержать NULL-параметры');
  const nullElement = expectDerElement(bytes, oid.next, 0x05, algorithm.contentEnd);
  if (nullElement.content.length !== 0 || nullElement.next !== algorithm.contentEnd) {
    throw new Error('Некорректные параметры RSA SPKI');
  }
  const bitString = expectDerElement(bytes, algorithm.next, 0x03, top.contentEnd);
  if (bitString.next !== top.contentEnd || !bitString.content.length || bitString.content[0] !== 0) {
    throw new Error('Некорректный BIT STRING RSA SPKI');
  }
  const publicKeyBytes = bitString.content.subarray(1);
  const rsaKey = expectDerElement(publicKeyBytes, 0, 0x30);
  if (rsaKey.end !== publicKeyBytes.length) throw new Error('Лишние байты после RSAPublicKey');
  const modulusElement = expectDerElement(publicKeyBytes, rsaKey.contentStart, 0x02, rsaKey.contentEnd);
  const exponentElement = expectDerElement(publicKeyBytes, modulusElement.next, 0x02, rsaKey.contentEnd);
  if (exponentElement.next !== rsaKey.contentEnd) throw new Error('Лишние поля в RSAPublicKey');
  const modulus = stripIntegerBytes(modulusElement.content);
  const exponent = stripIntegerBytes(exponentElement.content);
  return {
    modulus,
    exponent,
    modulusBits: modulusBitLength(modulus),
    publicKeyBytes
  };
}

export function validateRsaSpki(spkiBytes) {
  const parsed = parseRsaSpki(spkiBytes);
  if (![2048, 3072].includes(parsed.modulusBits)) {
    throw new Error('RSA-ключ устройства должен быть 2048 или 3072 бит');
  }
  if (!sameBytes(parsed.exponent, new Uint8Array([1, 0, 1]))) {
    throw new Error('RSA-ключ устройства должен иметь публичную экспоненту 65537');
  }
  return parsed;
}

function derLengthBytes(length) {
  if (length < 0x80) return new Uint8Array([length]);
  const parts = [];
  let value = length;
  while (value) {
    parts.unshift(value & 0xff);
    value >>= 8;
  }
  return new Uint8Array([0x80 | parts.length, ...parts]);
}

function derElement(tag, content) {
  return concatBytes(new Uint8Array([tag]), derLengthBytes(content.length), content);
}

function derSequence(...contents) {
  return derElement(0x30, concatBytes(...contents));
}

function derInteger(unsignedBytes) {
  let bytes = stripIntegerBytes(unsignedBytes);
  if (!bytes.length) bytes = new Uint8Array([0]);
  if (bytes[0] & 0x80) bytes = concatBytes(new Uint8Array([0]), bytes);
  return derElement(0x02, bytes);
}

export function spkiFromPkcs8(pkcs8Bytes) {
  const bytes = pkcs8Bytes instanceof Uint8Array ? pkcs8Bytes : new Uint8Array(pkcs8Bytes);
  const privateInfo = expectDerElement(bytes, 0, 0x30);
  if (privateInfo.end !== bytes.length) throw new Error('Лишние байты после PKCS#8');
  const version = expectDerElement(bytes, privateInfo.contentStart, 0x02, privateInfo.contentEnd);
  if (!sameBytes(stripIntegerBytes(version.content), new Uint8Array([0]))) {
    throw new Error('Поддерживается только PKCS#8 version 0');
  }
  const algorithm = expectDerElement(bytes, version.next, 0x30, privateInfo.contentEnd);
  const oid = expectDerElement(bytes, algorithm.contentStart, 0x06, algorithm.contentEnd);
  if (!sameBytes(oid.content, RSA_ENCRYPTION_OID)) throw new Error('Закрытый ключ не является RSA');
  const privateKeyElement = expectDerElement(bytes, algorithm.next, 0x04, privateInfo.contentEnd);
  const rsaPrivateKey = expectDerElement(privateKeyElement.content, 0, 0x30);
  if (rsaPrivateKey.end !== privateKeyElement.content.length) throw new Error('Повреждённый RSAPrivateKey');
  const rsaVersion = expectDerElement(privateKeyElement.content, rsaPrivateKey.contentStart, 0x02, rsaPrivateKey.contentEnd);
  const modulus = expectDerElement(privateKeyElement.content, rsaVersion.next, 0x02, rsaPrivateKey.contentEnd);
  const exponent = expectDerElement(privateKeyElement.content, modulus.next, 0x02, rsaPrivateKey.contentEnd);
  const rsaPublicKey = derSequence(derInteger(modulus.content), derInteger(exponent.content));
  const algorithmIdentifier = derSequence(
    derElement(0x06, RSA_ENCRYPTION_OID),
    derElement(0x05, new Uint8Array())
  );
  return derSequence(
    algorithmIdentifier,
    derElement(0x03, concatBytes(new Uint8Array([0]), rsaPublicKey))
  );
}

export function validateRsaPkcs8(pkcs8Bytes) {
  const spki = spkiFromPkcs8(pkcs8Bytes);
  const parsed = validateRsaSpki(spki);
  return { spki, ...parsed };
}

export async function createDeviceKeyEntry(deviceId) {
  const normalizedDeviceId = canonicalUuid(deviceId, 'device_id');
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    true,
    ['encrypt', 'decrypt']
  );
  const [spkiBuffer, pkcs8Buffer] = await Promise.all([
    crypto.subtle.exportKey('spki', pair.publicKey),
    crypto.subtle.exportKey('pkcs8', pair.privateKey)
  ]);
  const spki = bufferToBase64(spkiBuffer);
  const fingerprint = await sha256HexBytes(new Uint8Array(spkiBuffer));
  validateRsaSpki(new Uint8Array(spkiBuffer));
  return {
    id: `${normalizedDeviceId}:${fingerprint}`,
    deviceId: normalizedDeviceId,
    spki,
    pkcs8: bufferToBase64(pkcs8Buffer),
    fingerprint,
    createdAt: Date.now()
  };
}

export async function importPublicKey(spki) {
  const bytes = base64ToBytes(spki);
  validateRsaSpki(bytes);
  return crypto.subtle.importKey(
    'spki',
    bytes,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt']
  );
}

export async function importPrivateKey(pkcs8) {
  const bytes = base64ToBytes(pkcs8);
  validateRsaPkcs8(bytes);
  return crypto.subtle.importKey(
    'pkcs8',
    bytes,
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt']
  );
}

export async function hydrateDeviceKeyEntry(entry) {
  if (!entry) return null;
  return {
    ...entry,
    deviceId: canonicalUuid(entry.deviceId, 'device_id'),
    publicKey: await importPublicKey(entry.spki),
    privateKey: await importPrivateKey(entry.pkcs8)
  };
}

export async function createAesKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function importAesKeyBytes(rawKey) {
  if (!(rawKey instanceof Uint8Array) || rawKey.length !== AES_KEY_BYTES) {
    throw new Error('AES-GCM ключ сообщения должен быть ровно 32 байта');
  }
  return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function exportAesKeyBytes(aesKey) {
  return new Uint8Array(await crypto.subtle.exportKey('raw', aesKey));
}

export async function encryptBytesWithIv(bytes, aad, key, iv) {
  if (!(iv instanceof Uint8Array) || iv.length !== AES_GCM_IV_BYTES) throw new Error('AES-GCM IV должен быть ровно 12 байт');
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    key,
    bytes
  );
  return {
    key,
    iv: bytesToBase64(iv),
    data: bufferToBase64(ciphertext)
  };
}

export async function encryptBytes(bytes, aad, key = null) {
  const aesKey = key || await createAesKey();
  const iv = crypto.getRandomValues(new Uint8Array(AES_GCM_IV_BYTES));
  return encryptBytesWithIv(bytes, aad, aesKey, iv);
}

export async function decryptBytes(key, data, iv, aad) {
  const ivBytes = base64ToBytes(iv);
  const ciphertext = base64ToBytes(data);
  if (ivBytes.length !== AES_GCM_IV_BYTES) throw new Error('AES-GCM IV должен быть ровно 12 байт');
  if (ciphertext.length < AES_GCM_TAG_BYTES) throw new Error('AES-GCM ciphertext короче тега');
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBytes, additionalData: aad, tagLength: 128 },
    key,
    ciphertext
  );
  return new Uint8Array(plaintext);
}

export function validatedReplyTo(replyTo) {
  if (replyTo === null || replyTo === undefined) return null;
  if (typeof replyTo !== 'object' || Array.isArray(replyTo)) throw new Error('reply_to должен быть объектом');
  if (!['text', 'file'].includes(replyTo.kind)) throw new Error('reply_to.kind должен быть text или file');
  const result = {
    message_id: canonicalUuid(replyTo.message_id, 'reply_to.message_id'),
    sender_id: canonicalUuid(replyTo.sender_id, 'reply_to.sender_id'),
    kind: replyTo.kind
  };
  if (replyTo.preview !== undefined) {
    if (typeof replyTo.preview !== 'string' || ![...replyTo.preview].length) {
      throw new Error('reply_to.preview должен быть непустой строкой');
    }
    result.preview = [...replyTo.preview].slice(0, 200).join('');
  }
  return result;
}

function decodeReplyToField(value) {
  if (value === undefined || value === null) return null;
  try {
    return validatedReplyTo(value);
  } catch {
    return null;
  }
}

function attachReplyTo(payload, replyTo) {
  if (replyTo) payload.reply_to = replyTo;
  else delete payload.reply_to;
  return payload;
}

export function encodeTextPayload(text, replyTo = null) {
  if (typeof text !== 'string') throw new Error('Текст сообщения должен быть строкой');
  if ([...text].length > MAX_TEXT_CODEPOINTS) throw new Error('Текст сообщения превышает 4000 кодовых точек');
  const payload = { v: 1, kind: 'text', text };
  const validatedReply = validatedReplyTo(replyTo);
  if (validatedReply) payload.reply_to = validatedReply;
  const bytes = utf8ToBytes(JSON.stringify(payload));
  if (bytes.length > MAX_MESSAGE_PLAINTEXT_BYTES) throw new Error('Сериализованное сообщение превышает лимит 16368 байт');
  return bytes;
}

function validatedFileMetadata(metadata) {
  if (!metadata || typeof metadata !== 'object') throw new Error('Некорректные метаданные файла');
  const fileKey = base64ToBytes(metadata.file_key);
  const fileIv = base64ToBytes(metadata.file_iv);
  if (fileKey.length !== AES_KEY_BYTES) throw new Error('file_key должен быть 32 байта');
  if (fileIv.length !== AES_GCM_IV_BYTES) throw new Error('file_iv должен быть 12 байт');
  if (typeof metadata.name !== 'string' || !metadata.name || metadata.name.length > 255) throw new Error('Некорректное имя файла');
  if (typeof metadata.mime !== 'string' || !metadata.mime || metadata.mime.length > 128 || metadata.mime.includes(';')) {
    throw new Error('Некорректный MIME тип файла');
  }
  if (!Number.isSafeInteger(metadata.size) || metadata.size < 0) throw new Error('Некорректный размер файла');
  return {
    v: 1,
    kind: 'file',
    file_id: canonicalUuid(metadata.file_id, 'file_id'),
    name: metadata.name,
    mime: metadata.mime,
    size: metadata.size,
    file_key: bytesToBase64(fileKey),
    file_iv: bytesToBase64(fileIv)
  };
}

export function encodeFilePayload(metadata, replyTo = null) {
  const normalized = validatedFileMetadata(metadata);
  const validatedReply = validatedReplyTo(replyTo);
  if (validatedReply) normalized.reply_to = validatedReply;
  const bytes = utf8ToBytes(JSON.stringify(normalized));
  if (bytes.length > MAX_MESSAGE_PLAINTEXT_BYTES) throw new Error('Сериализованное описание файла превышает лимит 16368 байт');
  return bytes;
}

export function decodeMessagePayload(bytes, expectedType) {
  let payload;
  try {
    payload = JSON.parse(utf8ToBytesFatal(bytes));
  } catch {
    throw new Error('Неподдерживаемое или повреждённое зашифрованное сообщение');
  }
  if (!payload || payload.v !== 1 || typeof payload.kind !== 'string') {
    throw new Error('Неподдерживаемая версия или вид зашифрованного сообщения');
  }
  if (payload.kind !== expectedType) {
    throw new Error('Внутренний kind сообщения не совпадает с внешним type');
  }
  const replyTo = decodeReplyToField(payload.reply_to);
  if (payload.kind === 'text') {
    if (typeof payload.text !== 'string' || [...payload.text].length > MAX_TEXT_CODEPOINTS) {
      throw new Error('Некорректный текст в зашифрованном сообщении');
    }
    return attachReplyTo(payload, replyTo);
  }
  if (payload.kind === 'file') return attachReplyTo(validatedFileMetadata(payload), replyTo);
  throw new Error('Неподдерживаемый kind зашифрованного сообщения');
}

export async function wrapRawAesKey(rawKey, device) {
  if (!(rawKey instanceof Uint8Array) || rawKey.length !== AES_KEY_BYTES) {
    throw new Error('RSA-OAEP должен оборачивать ровно 32 байта AES-ключа');
  }
  const publicKey = device.publicKey || await importPublicKey(device.pubkey);
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawKey));
  if (![256, 384].includes(wrapped.length)) throw new Error('RSA-OAEP конверт должен быть 256 или 384 байта');
  return {
    device_id: canonicalUuid(device.device_id || device.deviceId, 'device_id'),
    key: bytesToBase64(wrapped)
  };
}

export async function wrapAesKey(aesKey, device) {
  return wrapRawAesKey(await exportAesKeyBytes(aesKey), device);
}

export async function wrapAesKeyForDevices(aesKey, devices) {
  const result = [];
  const seen = new Set();
  const rawKey = await exportAesKeyBytes(aesKey);
  for (const device of devices) {
    const deviceId = canonicalUuid(device.device_id || device.deviceId, 'device_id');
    if (seen.has(deviceId)) continue;
    seen.add(deviceId);
    result.push(await wrapRawAesKey(rawKey, device));
  }
  return result;
}

export async function unwrapAesKeyBytes(wrappedKey, privateKey) {
  const wrapped = base64ToBytes(wrappedKey);
  if (![256, 384].includes(wrapped.length)) throw new Error('RSA-OAEP конверт должен быть 256 или 384 байта');
  const rawKey = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'RSA-OAEP' },
    privateKey,
    wrapped
  ));
  if (rawKey.length !== AES_KEY_BYTES) throw new Error('RSA-OAEP конверт не содержит 32-байтовый AES-ключ');
  return rawKey;
}

export async function unwrapAesKey(wrappedKey, privateKey) {
  return importAesKeyBytes(await unwrapAesKeyBytes(wrappedKey, privateKey));
}

function normalizedBackupPassword(password) {
  if (typeof password !== 'string' || !password.length) throw new Error('Пароль резервной копии обязателен');
  return utf8ToBytes(password.normalize('NFC'));
}

async function deriveBackupKey(password, salt, iterations = BACKUP_ITERATIONS) {
  if (iterations !== BACKUP_ITERATIONS) throw new Error('amini-key-backup-1 требует 600000 итераций PBKDF2');
  const passwordKey = await crypto.subtle.importKey(
    'raw',
    normalizedBackupPassword(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt,
      iterations
    },
    passwordKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function backupAdditionalData(userId, sourceDeviceId) {
  return utf8ToBytes(`amini-key-backup-1:${canonicalUuid(userId, 'user_id')}:${canonicalUuid(sourceDeviceId, 'source_device_id')}`);
}

export async function packKeyBackupPayload(payloadBytes, password, userId, sourceDeviceId, salt = null, iv = null) {
  const actualSalt = salt || crypto.getRandomValues(new Uint8Array(16));
  const actualIv = iv || crypto.getRandomValues(new Uint8Array(12));
  if (actualSalt.length !== 16 || actualIv.length !== 12) throw new Error('Некорректные salt или IV резервной копии');
  const key = await deriveBackupKey(password, actualSalt);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: actualIv, additionalData: backupAdditionalData(userId, sourceDeviceId), tagLength: 128 },
    key,
    payloadBytes
  ));
  const packed = concatBytes(new Uint8Array([1]), actualSalt, actualIv, ciphertext);
  if (packed.length > 65536) throw new Error('Резервная копия превышает 65536 байт до Base64');
  return bytesToBase64(packed);
}

export async function createKeyBackup(entries, password, userId, sourceDeviceId) {
  const normalizedSourceDeviceId = canonicalUuid(sourceDeviceId, 'source_device_id');
  const keys = [];
  const seen = new Set();
  for (const entry of entries) {
    if (canonicalUuid(entry.deviceId, 'device_id') !== normalizedSourceDeviceId) {
      throw new Error('В backup устройства можно включать только ключи этого же source_device_id');
    }
    if (!/^[0-9a-f]{64}$/.test(entry.fingerprint || '')) throw new Error('Некорректный fingerprint ключа в backup');
    if (seen.has(entry.fingerprint)) continue;
    const pkcs8Bytes = base64ToBytes(entry.pkcs8);
    const derived = validateRsaPkcs8(pkcs8Bytes);
    const spkiBytes = base64ToBytes(entry.spki);
    validateRsaSpki(spkiBytes);
    if (!sameBytes(spkiBytes, derived.spki)) throw new Error('SPKI не соответствует PKCS#8 в backup');
    if (await sha256HexBytes(spkiBytes) !== entry.fingerprint) throw new Error('Fingerprint не соответствует SPKI в backup');
    seen.add(entry.fingerprint);
    keys.push({ fingerprint: entry.fingerprint, pkcs8: entry.pkcs8 });
  }
  if (!keys.length) throw new Error('Backup должен содержать минимум один ключ');
  const payload = utf8ToBytes(JSON.stringify({ keys }));
  return packKeyBackupPayload(payload, password, userId, normalizedSourceDeviceId);
}

export async function restoreKeyBackup(encryptedBlob, password, userId, sourceDeviceId) {
  const normalizedSourceDeviceId = canonicalUuid(sourceDeviceId, 'source_device_id');
  const packed = base64ToBytes(encryptedBlob);
  if (packed.length < 1 + 16 + 12 + 16 + 1 || packed.length > 65536 || packed[0] !== 1) {
    throw new Error('Неподдерживаемый формат amini-key-backup');
  }
  const salt = packed.subarray(1, 17);
  const iv = packed.subarray(17, 29);
  const ciphertext = packed.subarray(29);
  const key = await deriveBackupKey(password, salt);
  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: backupAdditionalData(userId, normalizedSourceDeviceId), tagLength: 128 },
      key,
      ciphertext
    ));
  } catch {
    throw new Error('Неверный пароль резервной копии или повреждённые данные');
  }
  let payload;
  try {
    payload = JSON.parse(utf8ToBytesFatal(plaintext));
  } catch {
    throw new Error('Повреждённый JSON резервной копии');
  }
  if (!payload || !Array.isArray(payload.keys) || !payload.keys.length) {
    throw new Error('Резервная копия не содержит ключей');
  }
  const result = [];
  const seen = new Set();
  for (const item of payload.keys) {
    if (!item || typeof item !== 'object') throw new Error('Повреждённая запись ключа резервной копии');
    if (!/^[0-9a-f]{64}$/.test(item.fingerprint || '')) throw new Error('Некорректный fingerprint в резервной копии');
    if (seen.has(item.fingerprint)) throw new Error('Повторяющийся ключ в резервной копии');
    const pkcs8Bytes = base64ToBytes(item.pkcs8);
    const derived = validateRsaPkcs8(pkcs8Bytes);
    const fingerprint = await sha256HexBytes(derived.spki);
    if (fingerprint !== item.fingerprint) throw new Error('Fingerprint не соответствует ключу резервной копии');
    await importPrivateKey(item.pkcs8);
    seen.add(item.fingerprint);
    result.push({
      id: `${normalizedSourceDeviceId}:${item.fingerprint}`,
      deviceId: normalizedSourceDeviceId,
      spki: bytesToBase64(derived.spki),
      pkcs8: item.pkcs8,
      fingerprint: item.fingerprint,
      createdAt: Date.now()
    });
  }
  return result;
}

export function constantTimeEqualBytes(first, second) {
  if (!(first instanceof Uint8Array) || !(second instanceof Uint8Array) || first.length !== second.length) return false;
  return sameBytes(first, second);
}

export function formatFingerprint(fingerprint) {
  if (!fingerprint) return 'неизвестен';
  return fingerprint.replace(/(.{4})(?=.)/g, '$1:').toUpperCase();
}
