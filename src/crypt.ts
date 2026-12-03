import { chacha20 } from "@noble/ciphers/chacha.js";
import { salsa20 } from "@noble/ciphers/salsa.js";
import { argon2d, argon2id } from "hash-wasm";
import { type Bytes, concat, hex, Reader, same, text, u32, unb64, unhex, utf8 } from "./bytes.js";
import { VaultError } from "./errors.js";
import { attr, child, parseXml, textOf } from "./xml.js";

export const sha256 = async (b: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
export const sha512 = async (b: Bytes): Promise<Bytes> => new Uint8Array(await crypto.subtle.digest("SHA-512", b));
export async function hmac(key: Bytes, data: Bytes): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

// --- keys ---

export interface Credentials {
  /** Null when there is none; an empty password is a password. */
  password?: string | null;
  keyFile?: Bytes | null;
  /** What `compositeKey` gave earlier, in place of both: for a key kept by the device. */
  composite?: Bytes;
}

async function keyFileKey(b: Bytes): Promise<Bytes> {
  if (b.length === 32) return b;
  let s = "";
  try {
    s = text(b);
  } catch {
    return sha256(b);
  }
  if (b.length === 64 && /^[0-9a-f]{64}$/i.test(s)) return unhex(s);
  if (!/^﻿?\s*(<\?xml|<KeyFile)/.test(s)) return sha256(b);
  let root;
  try {
    root = parseXml(s).root;
  } catch {
    return sha256(b);
  }
  const data = child(root.name === "KeyFile" ? (child(root, "Key") ?? root) : root, "Data");
  if (root.name !== "KeyFile" || !data) return sha256(b);
  const v = textOf(child(child(root, "Meta") ?? root, "Version")).trim();
  const body = textOf(data).replace(/\s+/g, "");
  let key: Bytes;
  try {
    key = v.startsWith("2") ? unhex(body) : unb64(body);
  } catch {
    throw new VaultError("bad-key-file", "the key file is damaged");
  }
  const sum = attr(data, "Hash");
  if (key.length !== 32 || (v.startsWith("2") && sum && hex((await sha256(key)).subarray(0, 4)) !== sum.toLowerCase())) throw new VaultError("bad-key-file", "the key file is damaged");
  return key;
}

export async function compositeKey(c: Credentials): Promise<Bytes> {
  if (c.composite) return c.composite;
  const parts: Bytes[] = [];
  if (typeof c.password === "string") parts.push(await sha256(utf8(c.password)));
  if (c.keyFile) parts.push(await keyFileKey(c.keyFile));
  return sha256(concat(...parts));
}

// --- turning the password into a key, slowly ---

export const KDF = { aes3: "c9d9f39a628a4460bf740d08c18a4fea", aes4: "7c02bb8279a74ac0927d114a00648238", argon2d: "ef636ddf8c29444b91f7a9a403e30a0c", argon2id: "9e298b1956db4773b23dfc3ec6f0a1e6" };

/** The typed dictionary of the header; values stay as bytes so unknown ones are written back as they were. */
export type Dict = { type: number; key: string; value: Bytes }[];

export function readDict(b: Bytes): Dict {
  const r = new Reader(b);
  if (r.u16() >> 8 !== 1) throw new VaultError("unsupported", "unknown key settings");
  const out: Dict = [];
  for (let type = r.u8(); type; type = r.u8()) out.push({ type, key: text(r.take(r.u32())), value: r.take(r.u32()) });
  return out;
}
export function writeDict(d: Dict): Bytes {
  const parts: Bytes[] = [Uint8Array.of(0, 1)];
  for (const e of d) parts.push(Uint8Array.of(e.type), u32(utf8(e.key).length), utf8(e.key), u32(e.value.length), e.value);
  return concat(...parts, Uint8Array.of(0));
}
export function dictBytes(d: Dict, key: string): Bytes {
  const e = d.find((x) => x.key === key);
  if (!e) throw new VaultError("damaged", "a key setting is missing");
  return e.value;
}
export function dictNum(d: Dict, key: string): number {
  const b = dictBytes(d, key);
  if (b.length !== 4 && b.length !== 8) throw new VaultError("damaged", "a key setting is damaged");
  const v = new DataView(b.buffer, b.byteOffset);
  const n = b.length === 8 ? v.getBigUint64(0, true) : BigInt(v.getUint32(0, true));
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new VaultError("too-costly", "the key settings ask for too much work");
  return Number(n);
}

// These settings are read before the file can be verified, so a made-up file must not freeze the device.
export const LIMITS = { memory: 1 << 30, argonWork: 64 * 2 ** 30, aesRounds: 2 ** 30, lanes: 64 };

async function aesKdf(key: Bytes, seed: Bytes, rounds: number): Promise<Bytes> {
  if (rounds > LIMITS.aesRounds) throw new VaultError("too-costly", "the key settings ask for too much work");
  if (seed.length !== 32) throw new VaultError("damaged", "a key setting is damaged");
  const k = await crypto.subtle.importKey("raw", seed, "AES-CBC", false, ["encrypt"]);
  // CBC over zeros encrypts the previous block again and again: many rounds in one call.
  const half = async (start: Bytes): Promise<Bytes> => {
    let block = start;
    for (let left = rounds; left > 0; ) {
      const n = Math.min(left, 65536);
      const out = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: block }, k, new Uint8Array(n * 16)));
      block = out.slice((n - 1) * 16, n * 16);
      left -= n;
    }
    return block;
  };
  return sha256(concat(...(await Promise.all([half(key.slice(0, 16)), half(key.slice(16))]))));
}

export interface Argon2Task { type: "d" | "id"; password: Bytes; salt: Bytes; memoryKb: number; iterations: number; parallelism: number; secret: Bytes | null }
export async function argon2(t: Argon2Task): Promise<Bytes> {
  const run = t.type === "id" ? argon2id : argon2d;
  return new Uint8Array(await run({ password: t.password, salt: t.salt, memorySize: t.memoryKb, iterations: t.iterations, parallelism: t.parallelism, hashLength: 32, outputType: "binary", ...(t.secret?.length ? { secret: t.secret } : {}) }));
}
let runArgon2 = argon2;
/** Runs the slow step elsewhere, such as in a worker that calls `argon2`. */
export function setArgon2(f: (t: Argon2Task) => Promise<Bytes>): void {
  runArgon2 = f;
}

export async function transformKey(key: Bytes, d: Dict): Promise<Bytes> {
  const id = hex(dictBytes(d, "$UUID"));
  if (id === KDF.aes3 || id === KDF.aes4) return aesKdf(key, dictBytes(d, "S"), dictNum(d, "R"));
  if (id !== KDF.argon2d && id !== KDF.argon2id) throw new VaultError("unsupported", "unknown key method");
  const memory = dictNum(d, "M");
  const iterations = dictNum(d, "I");
  const parallelism = dictNum(d, "P");
  if (memory > LIMITS.memory || memory * iterations > LIMITS.argonWork || parallelism > LIMITS.lanes) throw new VaultError("too-costly", "the key settings ask for too much work");
  if (dictNum(d, "V") !== 0x13 || d.some((x) => x.key === "A" && x.value.length)) throw new VaultError("unsupported", "unknown key settings");
  const secret = d.find((x) => x.key === "K")?.value ?? null;
  const salt = dictBytes(d, "S");
  if (salt.length < 8 || iterations < 1 || parallelism < 1 || memory < 8192 * parallelism) throw new VaultError("damaged", "a key setting is damaged");
  return runArgon2({ type: id === KDF.argon2id ? "id" : "d", password: key, salt, memoryKb: Math.floor(memory / 1024), iterations, parallelism, secret });
}

// --- the file's own encryption ---

export const CIPHER = { aes: "31c1f2e6bf714350be5805216afc5aff", chacha: "d6038a2b8b6f4cb5a524339a31dbb59a" };

async function aes(key: Bytes, iv: Bytes, data: Bytes, way: "encrypt" | "decrypt"): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", key, "AES-CBC", false, [way]);
  return new Uint8Array(await crypto.subtle[way]({ name: "AES-CBC", iv }, k, data));
}

export const ivLength = (cipher: string): number => (cipher === CIPHER.chacha ? 12 : 16);

export async function encrypt(cipher: string, key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  if (cipher === CIPHER.chacha) return chacha20(key, iv, data) as Bytes;
  return aes(key, iv, data, "encrypt");
}
export async function decrypt(cipher: string, key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  if (cipher !== CIPHER.aes && cipher !== CIPHER.chacha) throw new VaultError("unsupported", "this file uses an encryption that is not supported");
  if (iv.length !== ivLength(cipher)) throw new VaultError("damaged", "the file is damaged");
  if (cipher === CIPHER.chacha) return chacha20(key, iv, data) as Bytes;
  return aes(key, iv, data, "decrypt");
}

/** The stream protecting single values, used in the order of the document. */
export async function innerStream(id: number, key: Bytes): Promise<(b: Bytes) => Bytes> {
  let k: Bytes;
  let nonce: Bytes;
  if (id === 3) {
    const h = await sha512(key);
    k = h.slice(0, 32);
    nonce = h.slice(32, 44);
  } else if (id === 2) {
    k = await sha256(key);
    nonce = unhex("e830094b97205d2a");
  } else throw new VaultError("unsupported", "unknown protection of values");
  const cipher = id === 3 ? chacha20 : salsa20;
  let used = 0;
  return (b) => {
    // Start inside a 64-byte block where the last value ended.
    const skip = used % 64;
    const padded = new Uint8Array(skip + b.length);
    padded.set(b, skip);
    const out = cipher(k, nonce, padded, undefined, Math.floor(used / 64)).slice(skip) as Bytes;
    used += b.length;
    return out;
  };
}

export { same };
