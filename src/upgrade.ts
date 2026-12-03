import { gunzipSync } from "fflate";
import { type Bytes, unb64 } from "./bytes.js";
import { VaultError } from "./errors.js";
import { isProtected, type Kdbx, newKdf } from "./kdbx.js";
import { attr, child, els, setAttr, setText, textOf, walk } from "./xml.js";
import { poolIndex, readTime, writeTime } from "./vault.js";

const TIMES = new Set(["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged", "DeletionTime", "DatabaseNameChanged", "DatabaseDescriptionChanged", "DefaultUserNameChanged", "MasterKeyChanged", "RecycleBinChanged", "EntryTemplatesGroupChanged", "SettingsChanged"]);

/** Version 3 to version 4: attachments move out of the XML, times get their new form, Argon2 guards the key. */
export function upgrade(k: Kdbx): void {
  if (k.major !== 3) return;
  const meta = child(k.doc.root, "Meta");
  const refs = new Map<string, number>();
  const pool = meta && child(meta, "Binaries");
  for (const b of pool ? els(pool, "Binary") : []) {
    let data: Bytes = unb64(textOf(b));
    if (isProtected(attr(b, "Compressed"))) {
      try {
        data = gunzipSync(data) as Bytes;
      } catch {
        throw new VaultError("damaged", "an attachment is damaged");
      }
    }
    refs.set(attr(b, "ID") ?? "", poolIndex(k.binaries, { flags: isProtected(attr(b, "Protected")) ? 1 : 0, data }));
  }
  if (meta) meta.kids = meta.kids.filter((x) => !("name" in x && (x.name === "Binaries" || x.name === "HeaderHash")));
  for (const e of walk(k.doc.root)) {
    if (TIMES.has(e.name) && /^\d{4}-/.test(textOf(e).trim())) {
      const t = readTime(textOf(e).trim());
      if (t !== null) setText(e, writeTime(t));
    }
    if (e.name === "Binary") {
      const v = child(e, "Value");
      const ref = v && attr(v, "Ref");
      if (v && ref !== undefined) {
        const to = refs.get(ref);
        if (to === undefined) throw new VaultError("damaged", "an attachment is missing");
        setAttr(v, "Ref", String(to));
      } else if (v && textOf(v)) {
        // Written inside the entry itself.
        let data: Bytes = unb64(textOf(v));
        if (isProtected(attr(v, "Compressed"))) data = gunzipSync(data) as Bytes;
        const flags = isProtected(attr(v, "Protected")) ? 1 : 0;
        v.attrs = [["Ref", String(poolIndex(k.binaries, { flags, data }))]];
        v.kids = [];
      }
    }
  }
  k.major = 4;
  k.minor = 0;
  k.extra = [];
  k.kdf = newKdf();
  k.strong = null;
}
