'use strict';

const DB_NAME = 'amini-frontend';
const DB_VERSION = 3;
let dbPromise = null;
let legacyMigrationPromise = null;

export function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta');
      if (!db.objectStoreNames.contains('keyVersions')) db.createObjectStore('keyVersions', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('trust')) db.createObjectStore('trust', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('pending')) db.createObjectStore('pending', { keyPath: 'clientMsgId' });
      if (db.objectStoreNames.contains('texts')) {
        const existingTexts = request.transaction.objectStore('texts');
        if (existingTexts.keyPath !== 'id') db.deleteObjectStore('texts');
      }
      if (!db.objectStoreNames.contains('texts')) db.createObjectStore('texts', { keyPath: 'id' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error('IndexedDB blocked'));
  });
  return dbPromise;
}

export async function dbGet(store, key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(store, 'readonly').objectStore(store).get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export async function dbPut(store, value, key = undefined) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = key === undefined
      ? db.transaction(store, 'readwrite').objectStore(store).put(value)
      : db.transaction(store, 'readwrite').objectStore(store).put(value, key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

export async function dbDelete(store, key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(store, 'readwrite').objectStore(store).delete(key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

export async function dbGetAll(store) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(store, 'readonly').objectStore(store).getAll();
    request.onsuccess = () => resolve(request.result || []);
    request.onerror = () => reject(request.error);
  });
}

export async function dbClear(store) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const request = db.transaction(store, 'readwrite').objectStore(store).clear();
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

export async function migrateLegacyKeys() {
  if (legacyMigrationPromise) return legacyMigrationPromise;
  legacyMigrationPromise = (async () => {
    const db = await openDb();
    if (!db.objectStoreNames.contains('keys') || !db.objectStoreNames.contains('keyVersions')) return;
    const legacyEntries = await dbGetAll('keys');
    for (const entry of legacyEntries) {
      if (!entry?.deviceId || !/^[0-9a-f]{64}$/.test(entry.fingerprint || '')) continue;
      const id = `${entry.deviceId}:${entry.fingerprint}`;
      if (await dbGet('keyVersions', id)) continue;
      await dbPut('keyVersions', { ...entry, id });
    }
  })();
  return legacyMigrationPromise;
}

export async function getMeta(key) {
  return dbGet('meta', key);
}

export async function setMeta(key, value) {
  return dbPut('meta', value, key);
}

export async function deleteMeta(key) {
  return dbDelete('meta', key);
}
