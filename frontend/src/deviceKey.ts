// The customer's device key (Security Specification 10.2). An Ed25519 key made by the browser with
// WebCrypto, marked non-extractable and kept in IndexedDB: the page can ask it to sign, but cannot
// read the private key, and neither can the assistant. One key per customer on this browser.
import { bank } from "./api";

const DB = "guardian-device", STORE = "keys";

function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction(STORE, mode);
      const req = run(tx.objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    };
  });
}

const b64url = (b: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

type Stored = { keyId: string; privateKey: CryptoKey; publicKey: string };

const registered = new Set<string>();

export async function deviceKey(userId: string): Promise<Stored> {
  const found = await idb<Stored | undefined>("readonly", (s) => s.get(userId) as IDBRequest<Stored | undefined>);
  if (found?.publicKey) {
    // registering is idempotent; doing it once per page load keeps the key valid after a database reset
    if (!registered.has(userId)) {
      await bank.registerKey(userId, found.publicKey);
      registered.add(userId);
    }
    return found;
  }
  let pair: CryptoKeyPair;
  try {
    pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
  } catch {
    throw new Error("This browser cannot make an Ed25519 signing key. Use a current Chrome, Edge, Firefox or Safari.");
  }
  const pub = await crypto.subtle.exportKey("raw", pair.publicKey);
  const { key_id } = await bank.registerKey(userId, b64url(pub));
  const stored = { keyId: key_id, privateKey: pair.privateKey, publicKey: b64url(pub) };
  await idb("readwrite", (s) => s.put(stored, userId));
  registered.add(userId);
  return stored;
}

/** Sign the bank's challenge message (domain tag + SHA-256 of the canonical challenge). */
export async function signChallenge(userId: string, messageB64: string) {
  const k = await deviceKey(userId);
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, k.privateKey, unb64url(messageB64));
  return { key_id: k.keyId, signature: b64url(sig) };
}
