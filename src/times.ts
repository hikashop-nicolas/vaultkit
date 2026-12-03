import { b64, u64, unb64 } from "./bytes.js";

// Times are base64 seconds since year 1 in version 4, and ISO text in version 3.

/** Seconds from 0001-01-01 to 1970-01-01. */
const EPOCH = 62135596800n;
export function readTime(s: string): number | null {
  if (!s) return null;
  if (/^\d{4}-/.test(s)) {
    const t = Date.parse(s);
    return Number.isNaN(t) ? null : t;
  }
  try {
    const b = unb64(s);
    if (b.length !== 8) return null;
    return Number(new DataView(b.buffer).getBigInt64(0, true) - EPOCH) * 1000;
  } catch {
    return null;
  }
}
export const writeTime = (ms: number): string => b64(u64(BigInt(Math.floor(ms / 1000)) + EPOCH));
