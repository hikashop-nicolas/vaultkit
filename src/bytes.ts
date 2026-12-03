import { VaultError } from "./errors.js";

export type Bytes = Uint8Array<ArrayBuffer>;
const enc = new TextEncoder();
export const utf8 = (s: string): Bytes => enc.encode(s) as Bytes;
export const text = (b: Uint8Array): string => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
export function unhex(s: string): Bytes {
  if (s.length % 2 || !/^[0-9a-f]*$/i.test(s)) throw new VaultError("damaged", "bad hex");
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
}
export function b64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(s: string): Bytes {
  try {
    return Uint8Array.from(atob(s.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  } catch {
    throw new VaultError("damaged", "bad base64");
  }
}

/** Compares without stopping at the first difference. */
export function same(a: Uint8Array, b: Uint8Array): boolean {
  let d = a.length ^ b.length;
  for (let i = 0; i < a.length && i < b.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}
export const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
export const u32 = (n: number): Bytes => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
};
export const u64 = (n: bigint): Bytes => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
};

/** Reads forward, refusing to go past the end. */
export class Reader {
  at = 0;
  constructor(readonly buf: Bytes) {}
  get left(): number {
    return this.buf.length - this.at;
  }
  take(n: number): Bytes {
    if (n < 0 || n > this.left) throw new VaultError("damaged", "the file ends too early");
    this.at += n;
    return this.buf.slice(this.at - n, this.at);
  }
  private view(n: number): DataView {
    return new DataView(this.take(n).buffer);
  }
  u8 = (): number => this.take(1)[0]!;
  u16 = (): number => this.view(2).getUint16(0, true);
  u32 = (): number => this.view(4).getUint32(0, true);
}
