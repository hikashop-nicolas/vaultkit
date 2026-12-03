import { gunzipSync, gzipSync } from "fflate";
import { type Bytes, b64, concat, hex, random, Reader, same, text, u32, u64, unb64, unhex, utf8 } from "./bytes.js";
import { CIPHER, compositeKey, type Credentials, decrypt, type Dict, dictBytes, encrypt, hmac, innerStream, ivLength, KDF, readDict, sha256, sha512, transformKey, writeDict } from "./crypt.js";
import { VaultError } from "./errors.js";
import { fromV3, toV3 } from "./v3.js";
import { attr, child, type Doc, els, parseXml, setText, textOf, walk, writeXml } from "./xml.js";

// The KDBX container, versions 3 and 4. A file is saved in the version it was read.

export interface Field {
  id: number;
  data: Bytes;
}
export interface Attachment {
  flags: number;
  data: Bytes;
}
export interface Kdbx {
  /** The version read: 3 or 4. */
  major: number;
  minor: number;
  cipher: string;
  compressed: boolean;
  kdf: Dict;
  /** Header fields this library has no use for, written back as they were. */
  extra: Field[];
  innerExtra: Field[];
  binaries: Attachment[];
  /** Protected values are in the clear here, and protected again on save. */
  doc: Doc;
  /** SHA-256 of the password and key file. */
  key: Bytes;
  /** The slow key made from `key` and `kdf`, kept while the vault is open. Null: made at the next save. */
  strong: Bytes | null;
}

const SIG = unhex("03d9a29a67fb4bb5");
const wrong = (): VaultError => new VaultError("wrong-key", "wrong password or key file");
const damaged = (): VaultError => new VaultError("damaged", "the file is damaged");

export const isProtected = (v: string | undefined): boolean => /^true$/i.test(v ?? "");

async function unprotect(doc: Doc, id: number, key: Bytes): Promise<void> {
  if (id === 0) return;
  const stream = await innerStream(id, key);
  // Protected attachments of version 3 are bytes, not text: they stay in base64.
  const meta = child(doc.root, "Meta");
  const pool = new Set(meta ? els(meta, "Binaries").flatMap((b) => els(b, "Binary")) : []);
  const inner = new Set([...walk(doc.root)].filter((e) => e.name === "Binary").flatMap((b) => els(b, "Value")));
  for (const e of walk(doc.root)) {
    if (!isProtected(attr(e, "Protected"))) continue;
    const plain = stream(unb64(textOf(e)));
    setText(e, pool.has(e) || inner.has(e) ? b64(plain) : text(plain));
  }
}

/** Work that does not depend on the caller: never block it with huge unpacked data. */
const MAX_UNPACKED = 512 * 2 ** 20;
export function gunzip(b: Bytes): Bytes {
  if (b.length < 18 || new DataView(b.buffer, b.byteOffset + b.length - 4).getUint32(0, true) > MAX_UNPACKED) throw damaged();
  try {
    return gunzipSync(b) as Bytes;
  } catch {
    throw damaged();
  }
}

export type Known = Pick<Kdbx, "key" | "kdf" | "strong">;
/** `known` is a vault already open: its slow key is used again when the file asks for the same one. */
export async function load(file: Bytes, cred: Credentials, known?: Known): Promise<Kdbx> {
  try {
    return await read(file, cred, known);
  } catch (e) {
    // A strange file can trip any step (a bad character, a refused key size): all of that is damage.
    throw e instanceof VaultError ? e : damaged();
  }
}

async function read(file: Bytes, cred: Credentials, known?: Known): Promise<Kdbx> {
  const r = new Reader(file);
  if (file.length < 12 || !same(r.take(8), SIG)) throw new VaultError("not-kdbx", "this is not a KeePass 2 file");
  const minor = r.u16();
  const major = r.u16();
  if (major !== 3 && major !== 4) throw new VaultError("unsupported", "this version of the KeePass format is not supported");
  const fields: Field[] = [];
  for (;;) {
    const id = r.u8();
    const data = r.take(major === 4 ? r.u32() : r.u16());
    if (id === 0) break;
    fields.push({ id, data });
  }
  const headerEnd = r.at;
  const field = (id: number): Bytes => {
    const f = fields.find((x) => x.id === id);
    if (!f) throw damaged();
    return f.data;
  };
  const cipher = hex(field(2));
  const flag = new Reader(field(3)).u32();
  if (flag > 1) throw new VaultError("unsupported", "unknown compression");
  const seed = field(4);
  if (seed.length !== 32) throw damaged();
  const key = await compositeKey(cred);
  const kdf: Dict = major === 4 ? readDict(field(11)) : [
    { type: 0x42, key: "$UUID", value: unhex(KDF.aes3) }, { type: 5, key: "R", value: field(6) }, { type: 0x42, key: "S", value: field(5) },
  ];
  const again = known?.strong && same(known.key, key) && same(writeDict(known.kdf), writeDict(kdf)) ? known.strong : null;
  const strong = again ?? (await transformKey(key, kdf));
  const fileKey = await sha256(concat(seed, strong));
  const base = { strong, major, minor, cipher, compressed: flag === 1, kdf, extra: fields.filter((f) => !(major === 4 ? [2, 3, 4, 7, 11] : [2, 3, 4, 5, 6, 7, 8, 9, 10]).includes(f.id)), key };
  return major === 4 ? load4(r, headerEnd, base, fileKey, await sha512(concat(seed, strong, Uint8Array.of(1))), field(7)) : load3(r, headerEnd, base, fileKey, fields);
}

type Base = Omit<Kdbx, "doc" | "binaries" | "innerExtra">;

const blockKey = (index: bigint, hmacKey: Bytes): Promise<Bytes> => sha512(concat(u64(index), hmacKey));
const HEADER_BLOCK = 0xffffffffffffffffn;

async function load4(r: Reader, headerEnd: number, base: Base, fileKey: Bytes, hmacKey: Bytes, iv: Bytes): Promise<Kdbx> {
  const header = r.buf.slice(0, headerEnd);
  if (!same(r.take(32), await sha256(header))) throw damaged();
  // The header's check needs the key: when the plain one passed, a mismatch means a wrong password.
  if (!same(r.take(32), await hmac(await blockKey(HEADER_BLOCK, hmacKey), header))) throw wrong();
  const parts: Bytes[] = [];
  for (let i = 0n; ; i++) {
    const mac = r.take(32);
    const size = r.take(4);
    const data = r.take(new Reader(size).u32());
    if (!same(mac, await hmac(await blockKey(i, hmacKey), concat(u64(i), size, data)))) throw damaged();
    if (!data.length) break;
    parts.push(data);
  }
  let plain: Bytes;
  try {
    plain = await decrypt(base.cipher, fileKey, iv, concat(...parts));
  } catch (e) {
    throw e instanceof VaultError ? e : damaged();
  }
  const inner = new Reader(base.compressed ? gunzip(plain) : plain);
  const binaries: Attachment[] = [];
  const innerExtra: Field[] = [];
  let streamId = 0;
  let streamKey: Bytes = new Uint8Array(0);
  for (;;) {
    const id = inner.u8();
    const data = inner.take(inner.u32());
    if (id === 0) break;
    if (id === 1) streamId = new Reader(data).u32();
    else if (id === 2) streamKey = data;
    else if (id === 3) {
      if (!data.length) throw damaged();
      binaries.push({ flags: data[0]!, data: data.slice(1) });
    } else innerExtra.push({ id, data });
  }
  const doc = readDoc(inner.take(inner.left));
  await unprotect(doc, streamId, streamKey);
  return { ...base, binaries, innerExtra, doc };
}

function readDoc(b: Bytes): Doc {
  let s: string;
  try {
    s = text(b);
  } catch {
    throw damaged();
  }
  return parseXml(s);
}

async function load3(r: Reader, headerEnd: number, base: Base, fileKey: Bytes, fields: Field[]): Promise<Kdbx> {
  const get = (id: number): Bytes => {
    const f = fields.find((x) => x.id === id);
    if (!f) throw damaged();
    return f.data;
  };
  let plain: Bytes;
  try {
    plain = await decrypt(base.cipher, fileKey, get(7), r.take(r.left));
  } catch (e) {
    // Padding that does not fit: with this old format a wrong password looks like that.
    throw e instanceof VaultError ? e : wrong();
  }
  if (plain.length < 32 || !same(plain.subarray(0, 32), get(9))) throw wrong();
  const p = new Reader(plain.slice(32) as Bytes);
  const parts: Bytes[] = [];
  for (let i = 0; ; i++) {
    if (p.u32() !== i) throw damaged();
    const sum = p.take(32);
    const data = p.take(p.u32());
    if (!data.length) break;
    if (!same(sum, await sha256(data))) throw damaged();
    parts.push(data);
  }
  const body = concat(...parts);
  const doc = readDoc(base.compressed ? gunzip(body) : body);
  const meta = doc.root.kids.find((k) => "name" in k && k.name === "Meta");
  if (meta && "name" in meta) {
    const sum = meta.kids.find((k) => "name" in k && k.name === "HeaderHash");
    if (sum && "name" in sum && textOf(sum) && !same(unb64(textOf(sum)), await sha256(r.buf.slice(0, headerEnd)))) throw damaged();
  }
  await unprotect(doc, new Reader(get(10)).u32(), get(8));
  return { ...base, binaries: fromV3(doc), innerExtra: [], doc };
}

/**
 * A fresh seed, IV and value key each time; everything else as it was read. The salt of the slow key
 * stays until the password or the settings change: it guards against tables made in advance, and
 * keeping it makes a save quick enough to run in the background.
 */
export async function save(k: Kdbx): Promise<Bytes> {
  const seed = random(32);
  const iv = random(ivLength(k.cipher));
  if (!k.strong) {
    k.kdf = k.kdf.map((e) => (e.key === "S" ? { ...e, value: random(Math.max(32, e.value.length)) } : e));
    k.strong = await transformKey(k.key, k.kdf);
  }
  return k.major === 3 ? save3(k, k.strong, seed, iv) : save4(k, k.strong, seed, iv);
}

const BLOCK = 1 << 20;
function version(major: number, minor: number): Bytes {
  const ver = new Uint8Array(4);
  new DataView(ver.buffer).setUint16(0, minor, true);
  new DataView(ver.buffer).setUint16(2, major, true);
  return ver;
}

async function save3(k: Kdbx, strong: Bytes, seed: Bytes, iv: Bytes): Promise<Bytes> {
  const streamKey = random(32);
  const start = random(32);
  const f = (id: number, data: Bytes): Bytes => {
    const n = new Uint8Array(2);
    new DataView(n.buffer).setUint16(0, data.length, true);
    return concat(Uint8Array.of(id), n, data);
  };
  // Salsa20, the only protection of values every version 3 program knows.
  const header = concat(SIG, version(3, k.minor), f(2, unhex(k.cipher)), f(3, u32(k.compressed ? 1 : 0)), f(4, seed), f(5, dictBytes(k.kdf, "S")), f(6, dictBytes(k.kdf, "R")), f(7, iv), f(8, streamKey), f(9, start), f(10, u32(2)), ...k.extra.map((x) => f(x.id, x.data)), f(0, utf8("\r\n\r\n")));
  const doc = structuredClone(k.doc);
  toV3(doc, k.binaries, k.compressed, await sha256(header));
  const pool = new Set(els(child(doc.root, "Meta")!, "Binaries").flatMap((b) => els(b, "Binary")));
  const stream = await innerStream(2, streamKey);
  for (const e of walk(doc.root)) if (isProtected(attr(e, "Protected"))) setText(e, b64(stream(pool.has(e) ? unb64(textOf(e)) : utf8(textOf(e)))));
  const xml = utf8(writeXml(doc));
  const body = k.compressed ? (gzipSync(xml) as Bytes) : xml;
  const parts: Bytes[] = [start];
  for (let at = 0, i = 0; ; at += BLOCK, i++) {
    const data = body.slice(at, at + BLOCK);
    parts.push(u32(i), data.length ? await sha256(data) : new Uint8Array(32), u32(data.length), data);
    if (!data.length) break;
  }
  return concat(header, await encrypt(k.cipher, await sha256(concat(seed, strong)), iv, concat(...parts)));
}

async function save4(k: Kdbx, strong: Bytes, seed: Bytes, iv: Bytes): Promise<Bytes> {
  const { kdf } = k;
  const streamKey = random(64);
  const stream = await innerStream(3, streamKey);
  const doc = structuredClone(k.doc);
  for (const e of walk(doc.root)) if (isProtected(attr(e, "Protected"))) setText(e, b64(stream(utf8(textOf(e)))));
  const f = (id: number, data: Bytes): Bytes => concat(Uint8Array.of(id), u32(data.length), data);
  const inner = concat(
    f(1, u32(3)), f(2, streamKey), ...k.binaries.map((b) => f(3, concat(Uint8Array.of(b.flags), b.data))), ...k.innerExtra.map((x) => f(x.id, x.data)), f(0, new Uint8Array(0)),
    utf8(writeXml(doc)),
  );
  const body = await encrypt(k.cipher, await sha256(concat(seed, strong)), iv, k.compressed ? (gzipSync(inner) as Bytes) : inner);
  const header = concat(SIG, version(4, k.minor), f(2, unhex(k.cipher)), f(3, u32(k.compressed ? 1 : 0)), f(4, seed), f(7, iv), f(11, writeDict(kdf)), ...k.extra.map((x) => f(x.id, x.data)), f(0, utf8("\r\n\r\n")));
  const hmacKey = await sha512(concat(seed, strong, Uint8Array.of(1)));
  const out: Bytes[] = [header, await sha256(header), await hmac(await blockKey(HEADER_BLOCK, hmacKey), header)];
  let i = 0n;
  for (let at = 0; ; at += BLOCK, i++) {
    const data = body.slice(at, at + BLOCK);
    const size = u32(data.length);
    out.push(await hmac(await blockKey(i, hmacKey), concat(u64(i), size, data)), size, data);
    if (!data.length) break;
  }
  return concat(...out);
}

/** Saves, then opens the result and compares it: a file that cannot be read back is never handed out. */
export async function saveChecked(live: Kdbx, cred: Credentials): Promise<Bytes> {
  // The state at this moment: edits made while this runs belong to the next save.
  const k: Kdbx = { ...live, doc: structuredClone(live.doc), binaries: [...live.binaries] };
  if (!same(await compositeKey(cred), k.key)) throw wrong();
  const bytes = await save(k);
  if (live.key === k.key) Object.assign(live, { kdf: k.kdf, strong: k.strong });
  const back = await load(bytes, cred, k);
  const alike = writeXml(back.doc) === writeXml(k.doc) && back.binaries.length === k.binaries.length
    && back.binaries.every((b, i) => b.flags === k.binaries[i]!.flags && same(b.data, k.binaries[i]!.data));
  if (!alike) throw new VaultError("save-check", "the saved file did not match");
  return bytes;
}

/** The place of this content among the attachments, added when it is new. */
export function poolIndex(pool: Attachment[], a: Attachment): number {
  const i = pool.findIndex((b) => b.flags === a.flags && same(b.data, a.data));
  return i >= 0 ? i : pool.push(a) - 1;
}

export function newKdf(memoryMb = 64, iterations = 10, lanes = 2): Dict {
  return [
    { type: 0x42, key: "$UUID", value: unhex(KDF.argon2id) }, { type: 5, key: "I", value: u64(BigInt(iterations)) }, { type: 5, key: "M", value: u64(BigInt(memoryMb) * 1048576n) },
    { type: 4, key: "P", value: u32(lanes) }, { type: 0x42, key: "S", value: random(32) }, { type: 4, key: "V", value: u32(0x13) },
  ];
}
export { CIPHER, dictBytes };
