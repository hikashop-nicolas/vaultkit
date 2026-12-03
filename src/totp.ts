import type { Bytes } from "./bytes.js";

export interface TotpSettings { secret: Bytes; digits: number; period: number; hash: "SHA-1" | "SHA-256" | "SHA-512"; steam: boolean }

function base32(s: string): Bytes | null {
  const t = s.replace(/[\s=-]/g, "").toUpperCase();
  if (!t || /[^A-Z2-7]/.test(t)) return null;
  let bits = "";
  for (const c of t) bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0");
  return Uint8Array.from(bits.match(/.{8}/g) ?? [], (b) => parseInt(b, 2));
}

/** The one-time code settings of an entry, in the spellings of KeePassXC, KeePass and older plugins. */
export function parseOtp(field: (name: string) => string): TotpSettings | null {
  const make = (secret: Bytes | null, digits: number, period: number, algo: string, steam = false): TotpSettings | null => {
    const hash = /512/.test(algo) ? "SHA-512" : /256/.test(algo) ? "SHA-256" : "SHA-1";
    return secret?.length && digits >= 4 && digits <= 10 && period >= 1 && period <= 86400 ? { secret, digits, period, hash, steam } : null;
  };
  const otp = field("otp").trim();
  if (/^otpauth:\/\/totp\//i.test(otp)) {
    const q = new URLSearchParams(otp.slice(otp.indexOf("?") + 1));
    const steam = /steam/i.test(q.get("encoder") ?? "");
    return make(base32(q.get("secret") ?? ""), steam ? 5 : Number(q.get("digits") ?? 6), Number(q.get("period") ?? 30), q.get("algorithm") ?? "", steam);
  }
  if (otp.startsWith("key=")) {
    const q = new URLSearchParams(otp);
    return make(base32(q.get("key") ?? ""), Number(q.get("size") ?? 6), Number(q.get("step") ?? 30), q.get("otpHashMode") ?? "");
  }
  const native = field("TimeOtp-Secret-Base32");
  if (native) return make(base32(native), Number(field("TimeOtp-Length") || 6), Number(field("TimeOtp-Period") || 30), field("TimeOtp-Algorithm"));
  const seed = field("TOTP Seed");
  if (seed) {
    const [period = "30", digits = "6"] = field("TOTP Settings").split(";");
    const steam = digits === "S";
    return make(base32(seed), steam ? 5 : Number(digits) || 6, Number(period) || 30, "", steam);
  }
  return null;
}

/** The code now, and the seconds it has left. */
export async function totp(s: TotpSettings, now = Date.now()): Promise<{ code: string; left: number }> {
  const sec = Math.floor(now / 1000);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(Math.floor(sec / s.period)));
  const k = await crypto.subtle.importKey("raw", s.secret, { name: "HMAC", hash: s.hash }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
  const n = new DataView(h.buffer).getUint32(h[h.length - 1]! & 15) & 0x7fffffff;
  let code = "";
  if (s.steam) for (let i = 0, x = n; i < s.digits; i++, x = Math.floor(x / 26)) code += "23456789BCDFGHJKMNPQRTVWXY"[x % 26];
  else code = String(n % 10 ** s.digits).padStart(s.digits, "0");
  return { code, left: s.period - (sec % s.period) };
}
