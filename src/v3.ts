import { gzipSync } from "fflate";
import { type Bytes, b64, unb64 } from "./bytes.js";
import { VaultError } from "./errors.js";
import { type Attachment, gunzip, isProtected, type Kdbx, newKdf, poolIndex } from "./kdbx.js";
import { readTime, writeTime } from "./times.js";
import { attr, child, type Doc, el, els, isEl, setAttr, setText, textOf, walk } from "./xml.js";

// Version 3 keeps attachments inside the XML and spells times as ISO text. In memory a vault always
// has the version 4 shape; these two functions go from one to the other.

const TIMES = new Set(["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged", "DeletionTime", "DatabaseNameChanged", "DatabaseDescriptionChanged", "DefaultUserNameChanged", "MasterKeyChanged", "RecycleBinChanged", "EntryTemplatesGroupChanged", "SettingsChanged"]);

const drop = (doc: Doc, ...names: string[]): void => {
  const meta = child(doc.root, "Meta");
  if (meta) meta.kids = meta.kids.filter((x) => !(isEl(x) && names.includes(x.name)));
};

export function fromV3(doc: Doc): Attachment[] {
  const out: Attachment[] = [];
  const put = (e: Parameters<typeof attr>[0]): number => {
    const raw: Bytes = unb64(textOf(e));
    return poolIndex(out, { flags: isProtected(attr(e, "Protected")) ? 1 : 0, data: isProtected(attr(e, "Compressed")) ? gunzip(raw) : raw });
  };
  const refs = new Map<string, number>();
  for (const pool of els(child(doc.root, "Meta") ?? el("x"), "Binaries")) for (const b of els(pool, "Binary")) refs.set(attr(b, "ID") ?? "", put(b));
  drop(doc, "Binaries", "HeaderHash");
  for (const e of walk(doc.root)) {
    if (TIMES.has(e.name)) {
      const s = textOf(e).trim();
      const t = /^\d{4}-/.test(s) ? readTime(s) : null;
      if (t !== null) setText(e, writeTime(t));
    }
    if (e.name !== "Binary") continue;
    const v = child(e, "Value");
    if (!v) continue;
    const ref = attr(v, "Ref");
    if (ref !== undefined) {
      const to = refs.get(ref);
      if (to === undefined) throw new VaultError("damaged", "an attachment is missing");
      setAttr(v, "Ref", String(to));
    } else {
      // Written inside the entry itself.
      v.attrs = [["Ref", String(put(v))]];
      v.kids = [];
    }
  }
  return out;
}

/** Changes `doc`, a copy made for this save. Protected attachments are left for the caller to encrypt. */
export function toV3(doc: Doc, binaries: Attachment[], compressed: boolean, headerHash: Bytes): void {
  for (const e of walk(doc.root)) {
    if (!TIMES.has(e.name)) continue;
    const s = textOf(e).trim();
    const t = /^\d{4}-/.test(s) ? null : readTime(s);
    if (t !== null) setText(e, new Date(t).toISOString().replace(/\.\d+Z$/, "Z"));
  }
  drop(doc, "Binaries", "HeaderHash");
  let meta = child(doc.root, "Meta");
  if (!meta) doc.root.kids.unshift((meta = el("Meta")));
  meta.kids.unshift(el("HeaderHash", b64(headerHash)));
  if (!binaries.length) return;
  meta.kids.push(el("Binaries", binaries.map((b, i) => {
    const how: [string, string][] = b.flags & 1 ? [["Protected", "True"]] : compressed ? [["Compressed", "True"]] : [];
    return el("Binary", b64(how[0]?.[0] === "Compressed" ? (gzipSync(b.data) as Bytes) : b.data), [["ID", String(i)], ...how]);
  })));
}

/** To version 4, where Argon2 guards the password much better than version 3 can. */
export function upgrade(k: Kdbx): void {
  if (k.major !== 3) return;
  k.major = 4;
  k.minor = 0;
  k.extra = [];
  k.kdf = newKdf();
  k.strong = null;
}
