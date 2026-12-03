import { type Kdbx, poolIndex } from "./kdbx.js";
import { attr, child, type El, el, els, setAttr, setText, textOf } from "./xml.js";
import { contains, need, readTime, timeOf, uuidOf } from "./vault.js";

// Brings the changes of another copy (`b`) into this one (`a`). The newer state of an entry wins and
// the older one goes to its history; a deletion wins only over something not changed since.

interface Place { x: El; parent: El | null }

function index(root: El): Map<string, Place> {
  const out = new Map<string, Place>();
  const visit = (x: El, parent: El | null): void => {
    if (!out.has(uuidOf(x))) out.set(uuidOf(x), { x, parent });
    if (x.name === "Group") for (const c of [...els(x, "Entry"), ...els(x, "Group")]) visit(c, x);
  };
  visit(root, null);
  return out;
}

const rootOf = (k: Kdbx): El => child(child(k.doc.root, "Root")!, "Group")!;
const listOf = (k: Kdbx): El => need(child(k.doc.root, "Root")!, "DeletedObjects");
const mod = (x: El): number => timeOf(x, "LastModificationTime");

function deletions(k: Kdbx): Map<string, { at: number; e: El }> {
  const out = new Map<string, { at: number; e: El }>();
  for (const e of els(listOf(k), "DeletedObject")) {
    const at = readTime(textOf(child(e, "DeletionTime"))) ?? 0;
    const had = out.get(uuidOf(e));
    if (!had || had.at < at) out.set(uuidOf(e), { at, e });
  }
  return out;
}

const PART = new Set(["Group", "Entry", "History"]);
/** An element without its children of its own kind, its history and where and when it was used. */
function own(x: El): El {
  const c: El = { ...x, kids: x.kids.filter((k) => !("name" in k && PART.has(k.name))) };
  return structuredClone(c);
}
/** What two states must share to be the same content: times of use and place do not count. */
function print(x: El): string {
  const c = own(x);
  const t = child(c, "Times");
  if (t) t.kids = t.kids.filter((k) => "name" in k && (k.name === "Expires" || (k.name === "ExpiryTime" && /^true$/i.test(textOf(child(t, "Expires"))))));
  c.kids = c.kids.filter((k) => !("text" in k));
  return JSON.stringify(c);
}

export function merge(a: Kdbx, b: Kdbx): void {
  // Attachments of both, then b's references put right.
  const at = b.binaries.map((x) => poolIndex(a.binaries, x));
  const fix = (x: El): void => {
    for (const bin of els(x, "Binary")) {
      const v = child(bin, "Value");
      const ref = v && attr(v, "Ref");
      if (v && ref !== undefined && at[Number(ref)] !== undefined) setAttr(v, "Ref", String(at[Number(ref)]));
    }
    for (const h of els(x, "History")) for (const e of els(h, "Entry")) fix(e);
    if (x.name === "Group") for (const c of [...els(x, "Entry"), ...els(x, "Group")]) fix(c);
  };
  fix(rootOf(b));

  const mine = index(rootOf(a));
  const theirs = index(rootOf(b));
  const myDead = deletions(a);
  const theirDead = deletions(b);

  /** A group of b that a lacks, with the groups above it. */
  const ensureGroup = (id: string): El => {
    const had = mine.get(id);
    if (had?.x.name === "Group") return had.x;
    const t = theirs.get(id)!;
    const parent = t.parent ? ensureGroup(uuidOf(t.parent)) : rootOf(a);
    const g = own(t.x);
    parent.kids.push(g);
    mine.set(id, { x: g, parent });
    return g;
  };

  for (const [id, { x, parent }] of theirs) {
    const m = mine.get(id);
    if (!m) {
      const dead = myDead.get(id);
      if (dead && dead.at > mod(x)) continue;
      if (x.name === "Group") ensureGroup(id);
      else {
        const to = parent ? ensureGroup(uuidOf(parent)) : rootOf(a);
        const copy = structuredClone(x);
        const before = to.kids.findIndex((k) => "name" in k && k.name === "Group");
        to.kids.splice(before < 0 ? to.kids.length : before, 0, copy);
        mine.set(id, { x: copy, parent: to });
      }
      continue;
    }
    if (m.x.name !== x.name) continue;
    if (x.name === "Entry") mergeEntry(m.x, x);
    else if (mod(x) > mod(m.x)) {
      const kids = m.x.kids.filter((k) => "name" in k && (k.name === "Entry" || k.name === "Group"));
      m.x.kids = [...own(x).kids, ...kids];
    }
  }

  // Places: the later move wins. Never a group into itself.
  for (const [id, { x, parent }] of theirs) {
    const m = mine.get(id);
    if (!m?.parent || !parent || m.x.name !== x.name || uuidOf(parent) === uuidOf(m.parent)) continue;
    if (timeOf(x, "LocationChanged") <= timeOf(m.x, "LocationChanged")) continue;
    const to = ensureGroup(uuidOf(parent));
    if (contains(m.x, to)) continue;
    m.parent.kids.splice(m.parent.kids.indexOf(m.x), 1);
    to.kids.push(m.x);
    m.parent = to;
    const t = child(child(x, "Times")!, "LocationChanged");
    if (t) setText(need(need(m.x, "Times"), "LocationChanged"), textOf(t));
  }

  // Deleted over there and not changed here since. Groups last, and only once nothing is left in them.
  const drop = ([id, { x, parent }]: [string, Place]): void => {
    if (!parent || theirs.has(id)) return;
    const dead = theirDead.get(id);
    if (!dead || dead.at <= mod(x)) return;
    if (x.name === "Group" && (els(x, "Entry").length || els(x, "Group").length)) return;
    parent.kids.splice(parent.kids.indexOf(x), 1);
    mine.delete(id);
  };
  const all = [...mine];
  for (const p of all) if (p[1].x.name === "Entry") drop(p);
  for (const p of all.reverse()) if (p[1].x.name === "Group") drop(p);

  // The deletions of both, without what lives on.
  const list = listOf(a);
  for (const [id, d] of theirDead) {
    const had = myDead.get(id);
    if (!had) list.kids.push(structuredClone(d.e));
    else if (had.at < d.at) list.kids.splice(list.kids.indexOf(had.e), 1, structuredClone(d.e));
  }
  const living = index(rootOf(a));
  list.kids = list.kids.filter((k) => !("name" in k && k.name === "DeletedObject" && living.has(uuidOf(k))));

  mergeMeta(child(a.doc.root, "Meta"), child(b.doc.root, "Meta"));
  if (a.major === b.major) a.minor = Math.max(a.minor, b.minor);
}

function mergeEntry(a: El, b: El): void {
  const ha = need(a, "History");
  const seen = new Set<string>();
  const key = (e: El): string => `${mod(e)} ${print(e)}`;
  for (const e of els(ha, "Entry")) seen.add(key(e));
  const keep = (e: El): void => {
    if (seen.has(key(e))) return;
    seen.add(key(e));
    ha.kids.push(own(e));
  };
  const hb = child(b, "History");
  if (print(a) !== print(b)) {
    if (mod(b) > mod(a)) {
      keep(a);
      const place = child(child(a, "Times") ?? el("x"), "LocationChanged");
      a.kids = [...own(b).kids, ha];
      // Where the entry sits is settled apart.
      if (place) setText(need(need(a, "Times"), "LocationChanged"), textOf(place));
    } else keep(b);
  }
  for (const e of hb ? els(hb, "Entry") : []) keep(e);
  // A state that is the present one needs no copy in history.
  ha.kids = ha.kids.filter((k) => !("name" in k && k.name === "Entry" && key(k) === key(a)));
  const items = els(ha, "Entry").sort((x, y) => mod(x) - mod(y));
  ha.kids = [...ha.kids.filter((k) => !("name" in k && k.name === "Entry")), ...items];
}

/** Settings that carry the time of their last change. */
const PAIRS: [string, string[]][] = [
  ["DatabaseNameChanged", ["DatabaseName"]], ["DatabaseDescriptionChanged", ["DatabaseDescription"]], ["DefaultUserNameChanged", ["DefaultUserName"]],
  ["RecycleBinChanged", ["RecycleBinEnabled", "RecycleBinUUID"]], ["EntryTemplatesGroupChanged", ["EntryTemplatesGroup"]],
  ["SettingsChanged", ["Color", "HistoryMaxItems", "HistoryMaxSize", "MaintenanceHistoryDays", "MasterKeyChangeRec", "MasterKeyChangeForce", "MemoryProtection"]],
];

function mergeMeta(a: El | undefined, b: El | undefined): void {
  if (!a || !b) return;
  const time = (m: El, n: string): number => readTime(textOf(child(m, n))) ?? 0;
  const put = (n: string): void => {
    const from = child(b, n);
    if (!from) return;
    const had = child(a, n);
    if (had) a.kids.splice(a.kids.indexOf(had), 1, structuredClone(from));
    else a.kids.push(structuredClone(from));
  };
  for (const [stamp, names] of PAIRS) if (time(b, stamp) > time(a, stamp)) for (const n of [stamp, ...names]) put(n);
  for (const [box, item, id] of [["CustomIcons", "Icon", "UUID"], ["CustomData", "Item", "Key"]] as const) {
    const from = child(b, box);
    if (!from) continue;
    const to = need(a, box);
    for (const x of els(from, item)) {
      const had = els(to, item).find((y) => textOf(child(y, id)) === textOf(child(x, id)));
      if (!had) to.kids.push(structuredClone(x));
      else if ((readTime(textOf(child(x, "LastModificationTime"))) ?? 0) > (readTime(textOf(child(had, "LastModificationTime"))) ?? 0)) to.kids.splice(to.kids.indexOf(had), 1, structuredClone(x));
    }
  }
  for (const x of els(b)) if (!child(a, x.name)) a.kids.push(structuredClone(x));
}
