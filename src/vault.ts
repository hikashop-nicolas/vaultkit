import { type Bytes, b64, random, same, u64, unb64 } from "./bytes.js";
import { compositeKey, type Credentials, KDF } from "./crypt.js";
import { VaultError } from "./errors.js";
import { type Attachment, CIPHER, type Kdbx, load, newKdf, saveChecked } from "./kdbx.js";
import { merge } from "./merge.js";
import { attr, child, cleanText, type El, el, els, parseXml, setAttr, setText, textOf } from "./xml.js";
import { upgrade } from "./upgrade.js";

// What people see in a vault: groups and entries, over the file's own XML.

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

export const uuidOf = (e: El): string => textOf(child(e, "UUID")).trim();
export const NO_UUID = b64(new Uint8Array(16));
export const newUuid = (): string => b64(random(16));

export function need(e: El, name: string): El {
  let c = child(e, name);
  if (!c) {
    c = el(name);
    e.kids.push(c);
  }
  return c;
}
export const timeOf = (e: El, name: string): number => {
  const t = child(e, "Times");
  return (t && readTime(textOf(child(t, name)))) ?? 0;
};
export const setTime = (e: El, name: string, ms: number): void => setText(need(need(e, "Times"), name), writeTime(ms));

function newTimes(now: number): El {
  const t = writeTime(now);
  return el("Times", [el("CreationTime", t), el("LastModificationTime", t), el("LastAccessTime", t), el("ExpiryTime", t), el("Expires", "False"), el("UsageCount", "0"), el("LocationChanged", t)]);
}

export const isTrue = (e: El | undefined): boolean => /^true$/i.test(textOf(e).trim());

export const STANDARD = ["Title", "UserName", "Password", "URL", "Notes"] as const;

export class Vault {
  private constructor(public file: Kdbx, private cred: Credentials, private clock: () => number = Date.now) {}

  static async open(bytes: Bytes, cred: Credentials, clock?: () => number): Promise<Vault> {
    const k = await load(bytes, cred);
    const v = new Vault(k, cred, clock);
    v.rootGroup(); // a file without one is damaged
    return v;
  }

  /** Another copy of this vault, opened with the same password. Throws "wrong-key" when that one changed. */
  async openCopy(bytes: Bytes): Promise<Vault> {
    return new Vault(await load(bytes, this.cred, this.file), this.cred, this.clock);
  }

  static async create(name: string, cred: Credentials, o: { kdf?: Kdbx["kdf"]; clock?: () => number } = {}): Promise<Vault> {
    const now = (o.clock ?? Date.now)();
    const t = writeTime(now);
    const root = el("Group", [el("UUID", newUuid()), el("Name", name), el("Notes"), el("IconID", "48"), newTimes(now), el("IsExpanded", "True"), el("EnableAutoType", "null"), el("EnableSearching", "null"), el("LastTopVisibleEntry", NO_UUID)]);
    const doc = parseXml('<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<KeePassFile />\n');
    doc.root.kids = [
      el("Meta", [el("Generator", "vaultkit"), el("DatabaseName", name), el("DatabaseNameChanged", t), el("MasterKeyChanged", t), el("MasterKeyChangeRec", "-1"), el("MasterKeyChangeForce", "-1"),
        el("MemoryProtection", [el("ProtectTitle", "False"), el("ProtectUserName", "False"), el("ProtectPassword", "True"), el("ProtectURL", "False"), el("ProtectNotes", "False")]),
        el("RecycleBinEnabled", "True"), el("RecycleBinUUID", NO_UUID), el("RecycleBinChanged", t), el("HistoryMaxItems", "10"), el("HistoryMaxSize", "6291456"), el("SettingsChanged", t)]),
      el("Root", [root, el("DeletedObjects")]),
    ];
    return new Vault({ major: 4, minor: 0, cipher: CIPHER.aes, compressed: true, kdf: o.kdf ?? newKdf(), extra: [], innerExtra: [], binaries: [], doc, key: await compositeKey(cred), strong: null }, cred, o.clock);
  }

  /** The file's bytes, opened again and compared before they are handed out. */
  save(): Promise<Bytes> {
    return saveChecked(this.file, this.cred);
  }

  /** Brings a version 3 file to version 4, the one that can be saved. */
  upgrade(): void {
    upgrade(this.file);
  }
  get needsUpgrade(): boolean {
    return this.file.major === 3;
  }

  /** Takes in another copy of this vault (from disk, or from a conflicted copy). Nothing is lost: what loses goes to history. */
  merge(other: Vault): void {
    if (this.needsUpgrade) this.upgrade();
    const theirs: Kdbx = structuredClone(other.file);
    if (theirs.major === 3) upgrade(theirs);
    const mine = this.rootGroup();
    const same = uuidOf(mine) === uuidOf(new Vault(theirs, other.cred).rootGroup());
    if (!same) throw new VaultError("unsupported", "these are two different vaults");
    merge(this.file, theirs);
  }

  async changeKey(cred: Credentials): Promise<void> {
    this.file.key = await compositeKey(cred);
    this.file.strong = null;
    this.cred = cred;
    const m = this.meta();
    setText(need(m, "MasterKeyChanged"), writeTime(this.clock()));
  }

  meta(): El {
    return need(this.file.doc.root, "Meta");
  }
  rootGroup(): El {
    const g = child(child(this.file.doc.root, "Root") ?? el("x"), "Group");
    if (!g) throw new VaultError("damaged", "the file has no groups");
    return g;
  }

  groups(of: El = this.rootGroup()): El[] {
    return els(of, "Group");
  }
  entries(of: El): El[] {
    return els(of, "Entry");
  }
  /** Every group with its parent, the root one first. */
  *allGroups(): Generator<{ group: El; parent: El | null }> {
    const stack: { group: El; parent: El | null }[] = [{ group: this.rootGroup(), parent: null }];
    while (stack.length) {
      const x = stack.pop()!;
      yield x;
      for (const g of this.groups(x.group).reverse()) stack.push({ group: g, parent: x.group });
    }
  }
  *allEntries(): Generator<{ entry: El; group: El }> {
    for (const { group } of this.allGroups()) for (const entry of this.entries(group)) yield { entry, group };
  }
  parentOf(x: El): El | null {
    for (const { group } of this.allGroups()) if (group.kids.includes(x)) return group;
    return null;
  }

  // --- fields ---

  field(entry: El, key: string): string {
    return textOf(child(this.string(entry, key) ?? el("x"), "Value"));
  }
  fieldNames(entry: El): string[] {
    return els(entry, "String").map((s) => textOf(child(s, "Key")));
  }
  fieldProtected(entry: El, key: string): boolean {
    const s = this.string(entry, key);
    const v = s && child(s, "Value");
    return v ? /^true$/i.test(attr(v, "Protected") ?? "") : this.protectsByDefault(key);
  }
  private string(entry: El, key: string): El | undefined {
    return els(entry, "String").find((s) => textOf(child(s, "Key")) === key);
  }
  private protectsByDefault(key: string): boolean {
    const p = child(child(this.meta(), "MemoryProtection") ?? el("x"), `Protect${key}`);
    return p ? isTrue(p) : key === "Password" || key === "otp";
  }

  /**
   * Changes an entry, keeping its previous state in history. Changes to one entry within the same
   * `session` (one visit to its form) make a single history item.
   */
  edit(entry: El, change: () => void, session?: object): void {
    const before = structuredClone(entry);
    change();
    if (JSON.stringify(before) === JSON.stringify(entry)) return;
    if (!session || this.sessions.get(entry) !== session) {
      const h = need(entry, "History");
      before.kids = before.kids.filter((k) => !("name" in k && k.name === "History"));
      h.kids.push(before);
      if (session) this.sessions.set(entry, session);
    }
    setTime(entry, "LastModificationTime", this.after(before));
    this.trim(entry);
  }
  private sessions = new WeakMap<El, object>();

  /** Now, but never at or before the state it replaces: merging compares these times. */
  private after(before: El): number {
    return Math.max(Math.floor(this.clock() / 1000) * 1000, timeOf(before, "LastModificationTime") + 1000);
  }

  private trim(entry: El): void {
    const h = child(entry, "History");
    if (!h) return;
    const limit = (name: string, or: number): number => {
      const t = textOf(child(this.meta(), name)).trim();
      return /^-?\d+$/.test(t) ? Number(t) : or;
    };
    const max = limit("HistoryMaxItems", 10);
    const size = limit("HistoryMaxSize", 6291456);
    const items = els(h, "Entry");
    const weight = (e: El): number => JSON.stringify(e).length + els(e, "Binary").reduce((n, b) => n + (this.file.binaries[Number(attr(child(b, "Value") ?? el("x"), "Ref"))]?.data.length ?? 0), 0);
    let total = items.reduce((n, e) => n + weight(e), 0);
    while (items.length && ((max >= 0 && items.length > max) || (size >= 0 && total > size))) {
      const oldest = items.reduce((a, b) => (timeOf(b, "LastModificationTime") < timeOf(a, "LastModificationTime") ? b : a));
      items.splice(items.indexOf(oldest), 1);
      h.kids.splice(h.kids.indexOf(oldest), 1);
      total -= weight(oldest);
    }
  }

  setField(entry: El, key: string, value: string, o: { protect?: boolean; session?: object } = {}): void {
    this.edit(entry, () => {
      let s = this.string(entry, key);
      if (!s) {
        s = el("String", [el("Key", key), el("Value")]);
        if (this.protectsByDefault(key)) setAttr(child(s, "Value")!, "Protected", "True");
        // Fields sit together, before what follows them.
        const last = entry.kids.map((k) => "name" in k && k.name === "String").lastIndexOf(true);
        const times = entry.kids.findIndex((k) => "name" in k && k.name === "Times");
        entry.kids.splice((last >= 0 ? last : times >= 0 ? times : entry.kids.length - 1) + 1, 0, s);
      }
      const v = need(s, "Value");
      setText(v, cleanText(value));
      if (o.protect !== undefined) setAttr(v, "Protected", o.protect ? "True" : null);
    }, o.session);
  }
  removeField(entry: El, key: string): void {
    this.edit(entry, () => {
      const s = this.string(entry, key);
      if (s) entry.kids.splice(entry.kids.indexOf(s), 1);
    });
  }

  tags(x: El): string[] {
    return textOf(child(x, "Tags")).split(/[;,]/).map((s) => s.trim()).filter(Boolean);
  }
  setTags(entry: El, tags: string[]): void {
    this.edit(entry, () => setText(need(entry, "Tags"), cleanText(tags.join(";"))));
  }
  expiry(x: El): number | null {
    const t = child(x, "Times");
    return t && isTrue(child(t, "Expires")) ? timeOf(x, "ExpiryTime") : null;
  }
  setExpiry(entry: El, ms: number | null): void {
    this.edit(entry, () => {
      setText(need(need(entry, "Times"), "Expires"), ms === null ? "False" : "True");
      if (ms !== null) setTime(entry, "ExpiryTime", ms);
    });
  }

  history(entry: El): El[] {
    const h = child(entry, "History");
    return h ? els(h, "Entry") : [];
  }
  /** Goes back to an earlier state; the present one stays in history. */
  restore(entry: El, old: El): void {
    this.edit(entry, () => {
      const keep = entry.kids.filter((k) => "name" in k && (k.name === "UUID" || k.name === "History"));
      entry.kids = [...structuredClone(old).kids.filter((k) => !("name" in k && (k.name === "UUID" || k.name === "History"))), ...keep];
      entry.kids.sort((a, b) => Number("name" in b && b.name === "UUID") - Number("name" in a && a.name === "UUID"));
    });
  }

  // --- attachments ---

  attachments(entry: El): { name: string; data: Bytes }[] {
    return els(entry, "Binary").flatMap((b) => {
      const a = this.file.binaries[Number(attr(child(b, "Value") ?? el("x"), "Ref") ?? "-1")];
      return a ? [{ name: textOf(child(b, "Key")), data: a.data }] : [];
    });
  }
  attach(entry: El, name: string, data: Bytes): void {
    this.edit(entry, () => {
      for (const b of els(entry, "Binary")) if (textOf(child(b, "Key")) === name) entry.kids.splice(entry.kids.indexOf(b), 1);
      entry.kids.push(el("Binary", [el("Key", cleanText(name)), el("Value", "", [["Ref", String(poolIndex(this.file.binaries, { flags: 1, data }))]])]));
    });
  }
  detach(entry: El, name: string): void {
    this.edit(entry, () => {
      for (const b of els(entry, "Binary")) if (textOf(child(b, "Key")) === name) entry.kids.splice(entry.kids.indexOf(b), 1);
    });
  }

  // --- adding, moving, deleting ---

  addEntry(group: El): El {
    const now = this.clock();
    const e = el("Entry", [el("UUID", newUuid()), el("IconID", "0"), el("ForegroundColor"), el("BackgroundColor"), el("OverrideURL"), el("Tags"), newTimes(now)]);
    for (const k of STANDARD) {
      const v = el("Value");
      if (this.protectsByDefault(k)) setAttr(v, "Protected", "True");
      e.kids.push(el("String", [el("Key", k), v]));
    }
    e.kids.push(el("History"));
    // Entries come before groups.
    const at = group.kids.findIndex((k) => "name" in k && k.name === "Group");
    group.kids.splice(at < 0 ? group.kids.length : at, 0, e);
    return e;
  }
  addGroup(parent: El, name: string): El {
    const g = el("Group", [el("UUID", newUuid()), el("Name", cleanText(name)), el("Notes"), el("IconID", "48"), newTimes(this.clock()), el("IsExpanded", "True"), el("EnableAutoType", "null"), el("EnableSearching", "null"), el("LastTopVisibleEntry", NO_UUID)]);
    parent.kids.push(g);
    return g;
  }
  renameGroup(group: El, name: string): void {
    setText(need(group, "Name"), cleanText(name));
    setTime(group, "LastModificationTime", this.after(group));
  }
  move(x: El, to: El): void {
    const from = this.parentOf(x);
    if (!from || from === to || contains(x, to)) return;
    from.kids.splice(from.kids.indexOf(x), 1);
    to.kids.push(x);
    setTime(x, "LocationChanged", Math.max(Math.floor(this.clock() / 1000) * 1000, timeOf(x, "LocationChanged") + 1000));
  }

  recycleBin(): El | null {
    const m = this.meta();
    if (!isTrue(child(m, "RecycleBinEnabled"))) return null;
    const id = textOf(child(m, "RecycleBinUUID")).trim();
    if (id && id !== NO_UUID) for (const { group, parent } of this.allGroups()) if (parent && uuidOf(group) === id) return group;
    return null;
  }
  /** To the recycle bin; from there, or without one, for good. */
  remove(x: El): void {
    const root = this.rootGroup();
    if (x === root) return;
    let bin = this.recycleBin();
    if (isTrue(child(this.meta(), "RecycleBinEnabled")) && !bin) {
      bin = this.addGroup(root, "Recycle Bin");
      setText(need(bin, "IconID"), "43");
      setText(need(bin, "EnableAutoType"), "false");
      setText(need(bin, "EnableSearching"), "false");
      setText(need(this.meta(), "RecycleBinUUID"), uuidOf(bin));
      setText(need(this.meta(), "RecycleBinChanged"), writeTime(this.clock()));
    }
    if (bin && x !== bin && !contains(bin, x) && !contains(x, bin)) this.move(x, bin);
    else this.removeForGood(x);
  }
  removeForGood(x: El): void {
    const from = this.parentOf(x);
    if (!from) return;
    from.kids.splice(from.kids.indexOf(x), 1);
    const list = need(need(this.file.doc.root, "Root"), "DeletedObjects");
    const mark = (e: El): void => {
      const at = Math.max(this.clock(), timeOf(e, "LastModificationTime") + 1000);
      list.kids.push(el("DeletedObject", [el("UUID", uuidOf(e)), el("DeletionTime", writeTime(at))]));
      for (const c of [...els(e, "Group"), ...els(e, "Entry")]) mark(c);
    };
    mark(x);
  }
}

export function contains(outer: El, inner: El): boolean {
  return outer === inner || els(outer, "Group").some((g) => contains(g, inner)) || els(outer, "Entry").includes(inner);
}

/** The place of this content among the attachments, added when it is new. */
export function poolIndex(pool: Attachment[], a: Attachment): number {
  const i = pool.findIndex((b) => b.flags === a.flags && same(b.data, a.data));
  return i >= 0 ? i : pool.push(a) - 1;
}
export { KDF };
