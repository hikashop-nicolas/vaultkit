import kdbxweb from "kdbxweb";
import { describe, expect, it } from "vitest";
import { type Bytes, random, utf8 } from "./bytes.js";
import { newKdf } from "./kdbx.js";
import { generate } from "./password.js";
import { parseOtp, totp } from "./totp.js";
import { readTime, uuidOf, Vault, writeTime } from "./vault.js";
import { child, type El, els, textOf } from "./xml.js";

const CRED = { password: "made-up test only" };
let now = Date.UTC(2026, 0, 1);
const clock = (): number => (now += 1000);
const make = (): Promise<Vault> => Vault.create("Test", CRED, { kdf: newKdf(1, 1, 1), clock });
const copy = async (v: Vault): Promise<Vault> => Vault.open(await v.save(), CRED, clock);
const find = (v: Vault, title: string): El | undefined => [...v.allEntries()].map((x) => x.entry).find((e) => v.field(e, "Title") === title);
const byId = (v: Vault, id: string): El | undefined => [...v.allEntries()].map((x) => x.entry).find((e) => uuidOf(e) === id);
function add(v: Vault, title: string, pw = "p", group = v.rootGroup()): El {
  const e = v.addEntry(group);
  v.setField(e, "Title", title, { session: v });
  v.setField(e, "Password", pw, { session: v });
  return e;
}
/** Passwords an entry has or had. */
const known = (v: Vault, e: El): string[] => [e, ...v.history(e)].map((x) => v.field(x, "Password"));

describe("vault", () => {
  it("makes, saves and opens again", async () => {
    const v = await make();
    const e = add(v, "Mail", "s3cret & <é>");
    v.setField(e, "Custom", "x", { protect: true });
    v.setTags(e, ["a", "b"]);
    v.attach(e, "f.txt", utf8("hello"));
    const b = await copy(v);
    const f = find(b, "Mail")!;
    expect([b.field(f, "Password"), b.fieldProtected(f, "Custom"), b.fieldProtected(f, "Title"), b.tags(f)]).toEqual(["s3cret & <é>", true, false, ["a", "b"]]);
    expect(b.attachments(f)).toEqual([{ name: "f.txt", data: utf8("hello") }]);
  });
  it("is read by kdbxweb", async () => {
    const { argon2id } = await import("hash-wasm");
    kdbxweb.CryptoEngine.setArgon2Impl(async (p, s, m, i, l, par) => (await argon2id({ password: new Uint8Array(p), salt: new Uint8Array(s), memorySize: m, iterations: i, hashLength: l, parallelism: par, outputType: "binary" })).slice().buffer);
    const v = await make();
    const e = add(v, "Mail", "one");
    v.setField(e, "Password", "two");
    v.attach(e, "f", utf8("data"));
    v.remove(add(v, "Old"));
    const w = await kdbxweb.Kdbx.load((await v.save()).slice().buffer as ArrayBuffer, new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(CRED.password)));
    const g = w.getDefaultGroup();
    const m = g.entries[0]!;
    expect((m.fields.get("Password") as InstanceType<typeof kdbxweb.ProtectedValue>).getText()).toBe("two");
    expect(m.history.length).toBeGreaterThan(0);
    expect(m.binaries.size).toBe(1);
    expect(m.times.lastModTime!.getUTCFullYear()).toBe(2026);
    expect(g.groups[0]!.entries).toHaveLength(1);
  });
  it("keeps earlier states, one per visit, and goes back to them", async () => {
    const v = await make();
    const e = add(v, "Mail", "one");
    const before = v.history(e).length;
    const visit = {};
    for (const p of ["t", "tw", "two"]) v.setField(e, "Password", p, { session: visit });
    expect(v.history(e).length).toBe(before + 1);
    v.setField(e, "Password", "two");
    expect(v.history(e).length).toBe(before + 1);
    v.restore(e, v.history(e).at(-1)!);
    expect(v.field(e, "Password")).toBe("one");
    expect(known(v, e)).toContain("two");
  });
  it("limits history as the file asks", async () => {
    const v = await make();
    const e = add(v, "x");
    for (let i = 0; i < 30; i++) v.setField(e, "Password", `p${i}`);
    expect(v.history(e)).toHaveLength(10);
    expect(known(v, e)).toContain("p20");
  });
  it("uses the recycle bin, then deletes for good", async () => {
    const v = await make();
    const e = add(v, "x");
    v.remove(e);
    expect(v.parentOf(e)).toBe(v.recycleBin());
    v.remove(e);
    expect(v.parentOf(e)).toBeNull();
    expect((await copy(v)).file.doc.root).toBeTruthy();
    const bin = v.recycleBin()!;
    v.remove(bin);
    expect(v.recycleBin()).toBeNull();
  });
  it("never moves a group into itself", async () => {
    const v = await make();
    const g = v.addGroup(v.rootGroup(), "g");
    const h = v.addGroup(g, "h");
    v.move(g, h);
    expect(v.parentOf(g)).toBe(v.rootGroup());
  });
  it("keeps the slow key while open, and makes a new one with a new password", async () => {
    const v = await make();
    await v.save();
    const salt = JSON.stringify(v.file.kdf);
    add(v, "x");
    const t = performance.now();
    await v.save();
    expect(performance.now() - t).toBeLessThan(1000);
    expect(JSON.stringify(v.file.kdf)).toBe(salt);
    expect(find(await v.openCopy(await v.save()), "x")).toBeTruthy();
    await v.changeKey({ password: "another made-up" });
    await v.save();
    expect(JSON.stringify(v.file.kdf)).not.toBe(salt);
  });
  it("can be edited while it is being saved", async () => {
    const v = await make();
    const e = add(v, "x", "one");
    const saving = v.save();
    for (let i = 0; i < 20; i++) {
      v.setField(e, "Password", `p${i}`);
      v.attach(e, `f${i}`, random(10));
      await new Promise((r) => setTimeout(r, 0));
    }
    const early = await Vault.open(await saving, CRED, clock);
    expect(early.field(find(early, "x")!, "Password")).toBe("one");
    expect(v.field(find(await copy(v), "x")!, "Password")).toBe("p19");
  });
  it("changes the password", async () => {
    const v = await make();
    add(v, "x");
    await v.changeKey({ password: "new made-up" });
    const bytes = await v.save();
    await expect(Vault.open(bytes, CRED)).rejects.toMatchObject({ code: "wrong-key" });
    expect(find(await Vault.open(bytes, { password: "new made-up" }), "x")).toBeTruthy();
  });
  it("opens with a kept key, without the slow step when it is known", async () => {
    const v = await make();
    add(v, "x");
    const bytes = await v.save();
    const { key, kdf, strong } = v.file;
    const b = await Vault.open(bytes, { composite: key }, clock, { key, kdf, strong });
    expect(b.file.strong).toBe(strong);
    add(b, "y");
    expect(find(await Vault.open(await b.save(), CRED), "y")).toBeTruthy();
    await expect(Vault.open(bytes, { composite: key.map((x) => x ^ 1) as typeof key })).rejects.toMatchObject({ code: "wrong-key" });
  });
  it("reads both spellings of a time", () => {
    const t = Date.UTC(2031, 5, 7, 8, 9, 10);
    expect([readTime(writeTime(t)), readTime("2031-06-07T08:09:10Z"), readTime("junk")]).toEqual([t, t, null]);
  });
  it("saves version 3 with its attachments, and brings it to version 4", async () => {
    const C = kdbxweb;
    const cred = (): InstanceType<typeof C.Credentials> => new C.Credentials(C.ProtectedValue.fromString(CRED.password));
    const db = C.Kdbx.create(cred(), "Old");
    db.setVersion(3);
    const e = db.createEntry(db.getDefaultGroup());
    e.fields.set("Title", "T");
    e.fields.set("Password", C.ProtectedValue.fromString("pw é"));
    const plain = random(300), secret = random(300);
    e.binaries.set("plain", await db.createBinary(plain.slice().buffer));
    e.binaries.set("secret", await db.createBinary(C.ProtectedValue.fromBinary(secret.slice().buffer)));
    const v = await Vault.open(new Uint8Array(await db.save()) as Bytes, CRED, clock);
    expect(v.version).toBe(3);
    v.attach(find(v, "T")!, "added", secret.slice(5) as Bytes);
    v.setField(find(v, "T")!, "Password", "new é");
    // kdbxweb reads what we wrote, and we read what it writes back.
    const web = await C.Kdbx.load((await v.save()).slice().buffer, cred());
    expect(web.versionMajor).toBe(3);
    expect([...web.getDefaultGroup().entries[0]!.binaries.keys()].sort()).toEqual(["added", "plain", "secret"]);
    const again = await Vault.open(new Uint8Array(await web.save()) as Bytes, CRED, clock);
    const ours = await copy(v);
    v.upgrade();
    v.file.kdf = newKdf(1, 1, 1);
    const four = await copy(v);
    expect([again.version, ours.version, four.version]).toEqual([3, 3, 4]);
    for (const b of [again, ours, four]) {
      const x = find(b, "T")!;
      expect(b.field(x, "Password")).toBe("new é");
      expect(b.history(x).map((h) => b.field(h, "Password"))).toContain("pw é");
      expect(Object.fromEntries(b.attachments(x).map((a) => [a.name, [...a.data]]))).toEqual({ plain: [...plain], secret: [...secret], added: [...secret.slice(5)] });
      expect(Math.abs(readTime(textOf(child(child(x, "Times")!, "CreationTime")))! - Date.now())).toBeLessThan(60_000);
    }
  });
  it("merges version 3 files, and keeps an upgrade made elsewhere", async () => {
    const C = kdbxweb;
    const db = C.Kdbx.create(new C.Credentials(C.ProtectedValue.fromString(CRED.password)), "Old");
    db.setVersion(3);
    const start = new Uint8Array(await db.save()) as Bytes;
    const [a, b, c] = await Promise.all([1, 2, 3].map(() => Vault.open(start, CRED, clock))) as [Vault, Vault, Vault];
    add(a, "A");
    add(b, "B");
    a.merge(b);
    expect(a.version).toBe(3);
    add(c, "C");
    c.upgrade();
    c.file.kdf = newKdf(1, 1, 1);
    a.merge(await a.openCopy(await c.save()));
    expect(a.version).toBe(4);
    const d = await copy(a);
    expect([d.version, ...["A", "B", "C"].map((n) => !!find(d, n))]).toEqual([4, true, true, true]);
    // The other way round: still version 4.
    d.merge(b);
    expect((await copy(d)).version).toBe(4);
  });
});

describe("merging", () => {
  async function pair(): Promise<[Vault, Vault, El, El]> {
    const a = await make();
    add(a, "Mail", "start");
    const b = await copy(a);
    return [a, b, find(a, "Mail")!, find(b, "Mail")!];
  }
  it("takes new entries and groups from both sides", async () => {
    const [a, b] = await pair();
    add(a, "A");
    add(b, "B", "p", b.addGroup(b.addGroup(b.rootGroup(), "G"), "H"));
    a.merge(b);
    const c = await copy(a);
    expect([!!find(c, "A"), !!find(c, "B"), c.groups()[0] && textOf(child(c.groups()[0]!, "Name"))]).toEqual([true, true, "G"]);
  });
  it("keeps the later of two changes, with the other in history", async () => {
    for (const first of ["a", "b"]) {
      const [a, b, x, y] = await pair();
      for (const s of first === "a" ? ["a", "b"] : ["b", "a"]) s === "a" ? a.setField(x, "Password", "from a") : b.setField(y, "Password", "from b");
      a.merge(b);
      expect(a.field(x, "Password")).toBe(first === "a" ? "from b" : "from a");
      expect(known(a, x)).toEqual(expect.arrayContaining(["from a", "from b", "start"]));
    }
  });
  it("loses neither of two changes made in the same second", async () => {
    const [a, b, x, y] = await pair();
    const at = now + 5000;
    now = at - 1000;
    a.setField(x, "Password", "from a");
    now = at - 1000;
    b.setField(y, "Password", "from b");
    a.merge(b);
    expect(known(a, x)).toEqual(expect.arrayContaining(["from a", "from b"]));
  });
  it("deletes what the other side deleted, unless it was changed since", async () => {
    const [a, b, x, y] = await pair();
    b.removeForGood(y);
    const a2 = await copy(a);
    a2.merge(b);
    expect(find(a2, "Mail")).toBeUndefined();
    a.setField(x, "Password", "changed later");
    a.merge(b);
    expect(a.field(find(a, "Mail")!, "Password")).toBe("changed later");
    // and the deletion does not come back at the next merge
    a.merge(b);
    expect(find(a, "Mail")).toBeTruthy();
  });
  it("does not bring back what this side deleted", async () => {
    const [a, b, x] = await pair();
    a.removeForGood(x);
    a.merge(b);
    expect(find(a, "Mail")).toBeUndefined();
  });
  it("brings back a deleted group when something in it was changed elsewhere", async () => {
    const a = await make();
    add(a, "Mail", "p", a.addGroup(a.rootGroup(), "G"));
    const b = await copy(a);
    a.removeForGood(a.groups()[0]!);
    b.setField(find(b, "Mail")!, "Password", "new");
    a.merge(b);
    expect(a.field(find(a, "Mail")!, "Password")).toBe("new");
    expect(textOf(child(a.parentOf(find(a, "Mail")!)!, "Name"))).toBe("G");
  });
  it("follows the later move, and recycling", async () => {
    const [a, b, x, y] = await pair();
    const g = a.addGroup(a.rootGroup(), "G");
    a.move(x, g);
    b.remove(y);
    a.merge(b);
    expect(textOf(child(a.parentOf(x)!, "Name"))).toBe("Recycle Bin");
    expect(a.recycleBin()).toBe(a.parentOf(x));
  });
  it("keeps every entry when each side moved one group into the other", async () => {
    for (const first of ["a", "b"]) {
      const a = await make();
      for (const n of ["G", "H"]) add(a, `in ${n}`, n, a.addGroup(a.rootGroup(), n));
      const b = await copy(a);
      const go = (v: Vault, from: number, to: number): void => v.move(v.groups()[from]!, v.groups()[to]!);
      for (const s of first === "a" ? ["a", "b"] : ["b", "a"]) s === "a" ? go(a, 0, 1) : go(b, 1, 0);
      a.merge(b);
      const c = await copy(a);
      expect([!!find(c, "in G"), !!find(c, "in H")]).toEqual([true, true]);
    }
  });
  it("keeps attachments straight when both sides added some", async () => {
    const [a, b, x, y] = await pair();
    a.attach(x, "one", utf8("from a"));
    b.attach(y, "two", utf8("from b"));
    const z = add(b, "Z");
    b.attach(z, "three", utf8("z"));
    a.merge(b);
    const c = await copy(a);
    const all = [find(c, "Mail")!, ...c.history(find(c, "Mail")!)].flatMap((e) => c.attachments(e).map((t) => `${t.name}=${new TextDecoder().decode(t.data)}`));
    expect(all).toEqual(expect.arrayContaining(["one=from a", "two=from b"]));
    expect(c.attachments(find(c, "Z")!)).toEqual([{ name: "three", data: utf8("z") }]);
  });
  it("changes nothing when there is nothing new", async () => {
    const [a, b] = await pair();
    const before = JSON.stringify(a.file.doc.root);
    a.merge(b);
    expect(JSON.stringify(a.file.doc.root)).toBe(before);
  });
  it("refuses another vault", async () => {
    const [a] = await pair();
    const o = await make();
    expect(() => a.merge(o)).toThrow();
  });

  it("never loses a password through random edits on two copies, and both end up alike", async () => {
    let seed = Number(process.env.SEED ?? 7);
    const rnd = (n: number): number => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) >> 8) % n;
    for (let round = 0; round < Number(process.env.ROUNDS ?? 60); round++) {
      const a = await make();
      for (const v of [a]) child(v.meta(), "HistoryMaxItems")!.kids = [{ text: "-1" }];
      for (let i = 0; i < 4; i++) add(a, `e${i}`, `start${round}-${i}`, rnd(2) ? a.rootGroup() : a.addGroup(a.rootGroup(), `g${i}`));
      const b = await copy(a);
      const wrote = new Map<string, Set<string>>();
      const gone = new Set<string>();
      const note = (v: Vault, e: El): void => void (wrote.get(uuidOf(e)) ?? wrote.set(uuidOf(e), new Set()).get(uuidOf(e))!).add(v.field(e, "Password"));
      for (const { entry } of a.allEntries()) note(a, entry);
      for (let i = 0; i < 25; i++) {
        const v = rnd(2) ? a : b;
        if (!rnd(3)) now -= 1000; // two changes in one second happen
        const all = [...v.allEntries()].map((x) => x.entry);
        const e = all[rnd(Math.max(1, all.length))];
        const groups = [...v.allGroups()].map((g) => g.group);
        const g = groups[rnd(groups.length)]!;
        const what = rnd(8);
        if (what < 3 && e) { v.setField(e, "Password", `r${round}-${i}`); note(v, e); }
        else if (what === 3) note(v, add(v, `n${i}`, `n${round}-${i}`, g));
        else if (what === 4 && e) v.move(e, g);
        else if (what === 5) v.addGroup(g, `ng${i}`);
        else if (what === 6 && e && !rnd(3)) { 
          // What was written on this copy alone goes with the deletion; what the other copy holds must stay.
          const other = byId(v === a ? b : a, uuidOf(e));
          const kept = new Set(other ? known(v === a ? b : a, other) : []);
          wrote.set(uuidOf(e), new Set([...wrote.get(uuidOf(e))!].filter((p) => kept.has(p))));
          gone.add(uuidOf(e));
          v.removeForGood(e);
        }
        else if (what === 7) v.move(groups[rnd(groups.length)]!, g);
      }
      const a0 = await copy(a);
      a.merge(b);
      b.merge(a0);
      for (const v of [a, b]) {
        const ids = [...v.allEntries()].map((x) => uuidOf(x.entry));
        expect(new Set(ids).size, "no doubles").toBe(ids.length);
        const gids = [...v.allGroups()].map((x) => uuidOf(x.group));
        expect(new Set(gids).size).toBe(gids.length);
        for (const [id, set] of wrote) {
          const e = byId(v, id);
          if (!e) expect(gone.has(id), `entry lost in round ${round}`).toBe(true);
          else expect(known(v, e), `round ${round}`).toEqual(expect.arrayContaining([...set]));
        }
      }
      const places = (v: Vault): string[] => [...v.allEntries()].map((x) => uuidOf(x.entry)).sort();
      expect(places(a), `round ${round}`).toEqual(places(b));
      expect(els(child(a.file.doc.root, "Root")!, "Group")).toHaveLength(1);
      const again = [...a.allEntries()].map((x) => x.entry).length;
      a.merge(b);
      expect([...a.allEntries()].length).toBe(again);
    }
  }, 120_000);
});

describe("small tools", () => {
  it("makes passwords with every chosen kind", () => {
    for (let i = 0; i < 200; i++) expect(generate({ length: 8 })).toMatch(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\w]|.*_)[^O0Il1]{8}$/);
    expect(generate({ length: 12, upper: false, digits: false, symbols: false })).toMatch(/^[a-z]{12}$/);
  });
  it("makes the one-time codes of RFC 6238", async () => {
    const secret = utf8("12345678901234567890");
    for (const [t, code] of [[59, "94287082"], [1111111109, "07081804"], [2000000000, "69279037"]] as const) expect((await totp({ secret, digits: 8, period: 30, hash: "SHA-1", steam: false }, t * 1000)).code).toBe(code);
    expect((await totp({ secret: utf8("1234567890".repeat(6) + "1234"), digits: 8, period: 30, hash: "SHA-512", steam: false }, 59_000)).code).toBe("90693936");
  });
  it("reads the spellings of one-time code settings", () => {
    const f = (o: Record<string, string>) => parseOtp((n) => o[n] ?? "");
    expect(f({ otp: "otpauth://totp/A:b?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256" })).toMatchObject({ digits: 8, period: 60, hash: "SHA-256" });
    expect(f({ "TimeOtp-Secret-Base32": "GEZD GNBV", "TimeOtp-Algorithm": "HMAC-SHA-512" })).toMatchObject({ digits: 6, hash: "SHA-512" });
    expect(f({ "TOTP Seed": "gezdgnbv", "TOTP Settings": "30;S" })).toMatchObject({ steam: true, digits: 5 });
    expect([f({}), f({ otp: "otpauth://totp/x?secret=1!" })]).toEqual([null, null]);
  });
});
