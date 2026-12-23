import type { EncryptedKeyBundleRecord } from '@pqc/crypto-engine';

const DB_NAME = 'pqzk-vault-keystore';
const DB_VERSION = 1;
const STORE_NAME = 'encrypted_keys';

function openKeystoreDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'storageKey' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB keystore'));
  });
}

function makeKey(userId: string, deviceId: string): string {
  return `${userId}::${deviceId}`;
}

export interface StoredEncryptedKeyEntry extends EncryptedKeyBundleRecord {
  storageKey: string;
}

export async function saveEncryptedKeyRecord(record: EncryptedKeyBundleRecord): Promise<void> {
  const db = await openKeystoreDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      const entry: StoredEncryptedKeyEntry = {
        ...record,
        storageKey: makeKey(record.userId, record.deviceId),
      };
      store.put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to persist encrypted key'));
    });
  } finally {
    db.close();
  }
}

export async function loadEncryptedKeyRecord(
  userId: string,
  deviceId: string
): Promise<EncryptedKeyBundleRecord | null> {
  const db = await openKeystoreDb();
  try {
    return await new Promise<EncryptedKeyBundleRecord | null>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.get(makeKey(userId, deviceId));
      req.onsuccess = () => {
        const res = req.result as StoredEncryptedKeyEntry | undefined;
        resolve(res ?? null);
      };
      req.onerror = () => reject(req.error ?? new Error('Failed to read encrypted key'));
    });
  } finally {
    db.close();
  }
}

export async function listEncryptedKeyRecordsForUser(
  userId: string
): Promise<EncryptedKeyBundleRecord[]> {
  const db = await openKeystoreDb();
  try {
    return await new Promise<EncryptedKeyBundleRecord[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();
      req.onsuccess = () => {
        const all = (req.result as StoredEncryptedKeyEntry[]) ?? [];
        resolve(all.filter((entry) => entry.userId === userId));
      };
      req.onerror = () => reject(req.error ?? new Error('Failed to list encrypted keys'));
    });
  } finally {
    db.close();
  }
}

export async function deleteEncryptedKeyRecord(userId: string, deviceId: string): Promise<void> {
  const db = await openKeystoreDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(makeKey(userId, deviceId));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to delete encrypted key'));
    });
  } finally {
    db.close();
  }
}
