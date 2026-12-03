import kdbxweb from "kdbxweb";
import { argon2d, argon2id } from "hash-wasm";
import { beforeAll, describe, expect, it } from "vitest";
import { type Bytes, concat, hex, random, u32, u64, unhex, utf8 } from "./bytes.js";
import { CIPHER, innerStream, KDF } from "./crypt.js";
import { type Kdbx, load, newKdf, save, saveChecked } from "./kdbx.js";
import { attr, child, el, els, parseXml, setText, textOf, walk, writeXml } from "./xml.js";
import { compositeKey } from "./crypt.js";

const PW = { password: "made-up test only é漢" };
const { Kdbx: Web, Credentials, ProtectedValue, CryptoEngine, Consts } = kdbxweb;
const webCred = (pw = PW.password, key?: ArrayBuffer): InstanceType<typeof Credentials> => new Credentials(ProtectedValue.fromString(pw), key);
const ab = (b: Uint8Array): ArrayBuffer => b.slice().buffer as ArrayBuffer;

beforeAll(() => {
  CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type) =>
    (await (type === 2 ? argon2id : argon2d)({ password: new Uint8Array(password), salt: new Uint8Array(salt), memorySize: memory, iterations, hashLength: length, parallelism, outputType: "binary" })).slice().buffer);
});

/** A vault written by kdbxweb. */
async function foreign(setup: (db: InstanceType<typeof Web>) => void = () => {}, cred = webCred()): Promise<Bytes> {
  const db = Web.create(cred, "Test");
  setup(db);
  const e = db.createEntry(db.getDefaultGroup());
  e.fields.set("Title", "Ünï <&> title");
  e.fields.set("Password", ProtectedValue.fromString("p&<>\"é"));
  const second = db.createEntry(db.getDefaultGroup());
  second.fields.set("Password", ProtectedValue.fromString("second".repeat(40)));
  return new Uint8Array(await db.save());
}
const light = (db: InstanceType<typeof Web>): void => {
  db.header.kdfParameters!.set("M", kdbxweb.VarDictionary.ValueType.UInt64, new kdbxweb.Int64(1 << 20));
};
const passwords = (k: Kdbx): string[] => [...walk(k.doc.root)].filter((e) => attr(e, "Protected")).map(textOf);

async function made(over: Partial<Kdbx> = {}, pw = PW): Promise<Kdbx> {
  const doc = parseXml('<?xml version="1.0" encoding="utf-8"?>\n<KeePassFile><Meta><Generator>x</Generator><FutureMeta a="1">keep</FutureMeta></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><FutureThing><Deep/></FutureThing><String><Key>Title</Key><Value>T</Value></String><String><Key>Password</Key><Value Protected="True">one</Value></String></Entry></Group></Root></KeePassFile>\n');
  return { major: 4, minor: 1, cipher: CIPHER.aes, compressed: true, kdf: newKdf(1, 2, 1), extra: [], innerExtra: [], binaries: [], doc, key: await compositeKey(pw), strong: null, ...over };
}

describe("files from kdbxweb", () => {
  it("opens, saves and hands back version 4", async () => {
    const k = await load(await foreign(light), PW);
    expect(passwords(k)).toEqual(["p&<>\"é", "second".repeat(40)]);
    const back = await Web.load(ab(await saveChecked(k, PW)), webCred());
    const e = back.getDefaultGroup().entries;
    expect(e[0]!.fields.get("Title")).toBe("Ünï <&> title");
    expect((e[0]!.fields.get("Password") as InstanceType<typeof ProtectedValue>).getText()).toBe("p&<>\"é");
    expect((e[1]!.fields.get("Password") as InstanceType<typeof ProtectedValue>).getText()).toBe("second".repeat(40));
  });
  it("opens ChaCha20, Argon2id, AES-KDF and uncompressed files", async () => {
    for (const set of [
      (db: InstanceType<typeof Web>) => { light(db); db.header.dataCipherUuid = new kdbxweb.KdbxUuid(Consts.CipherId.ChaCha20); },
      (db: InstanceType<typeof Web>) => { db.setKdf(Consts.KdfId.Argon2id); light(db); db.header.compression = 0; },
      (db: InstanceType<typeof Web>) => { db.setKdf(Consts.KdfId.Aes); },
    ]) {
      const k = await load(await foreign(set), PW);
      expect(passwords(k)[0]).toBe("p&<>\"é");
      expect((await Web.load(ab(await save(k)), webCred())).getDefaultGroup().entries).toHaveLength(2);
    }
  });
  it("opens version 3 and saves it as version 3, with only the header and the values new", async () => {
    const bytes = await foreign((db) => db.setVersion(3));
    const k = await load(bytes, PW);
    expect(k.major).toBe(3);
    expect(passwords(k)).toEqual(["p&<>\"é", "second".repeat(40)]);
    const a = await saveChecked(k, PW);
    const b = await saveChecked(k, PW);
    for (const x of [a, b]) expect([x[8], x[10]]).toEqual([1, 3]);
    expect(hex(a.subarray(12, 400))).not.toBe(hex(b.subarray(12, 400)));
    const web = await Web.load(ab(a), webCred());
    expect(web.versionMajor).toBe(3);
    const got = [...web.getDefaultGroup().entries].map((e) => (e.fields.get("Password") as InstanceType<typeof ProtectedValue>).getText());
    expect(got).toEqual(["p&<>\"é", "second".repeat(40)]);
    expect(web.getDefaultGroup().entries[0]!.fields.get("Title")).toBe("Ünï <&> title");
    for (const e of web.getDefaultGroup().entries) expect(Math.abs(e.times.creationTime!.getTime() - Date.now())).toBeLessThan(60_000);
    await expect(load(a, { password: "wrong" })).rejects.toMatchObject({ code: "wrong-key" });
  });
  it("version 3: any changed byte is noticed or changes nothing", async () => {
    const k = await load(await foreign((db) => db.setVersion(3)), PW);
    const good = await saveChecked(k, PW);
    const want = writeXml(k.doc);
    for (let i = 12; i < good.length; i += 7) {
      const bad = good.slice() as Bytes;
      bad[i]! ^= 1;
      const r = await load(bad, PW).then((x) => writeXml(x.doc), () => "refused");
      expect(["refused", want], `byte ${i}`).toContain(r);
    }
    for (const cut of [1, 16, 100]) await expect(load(good.slice(0, -cut) as Bytes, PW)).rejects.toThrow();
  });
  it("version 3: large files, no compression, key file", async () => {
    const keyFile = random(32);
    const k = await load(await foreign((db) => db.setVersion(3)), PW);
    k.compressed = false;
    k.key = await compositeKey({ ...PW, keyFile });
    k.strong = null;
    const big = concat(...Array.from({ length: 49 }, () => random(65536)), random(5));
    k.binaries.push({ flags: 1, data: big }, { flags: 0, data: random(0) });
    const back = await load(await saveChecked(k, { ...PW, keyFile }), { ...PW, keyFile });
    expect([back.compressed, back.binaries.length, hex(back.binaries[0]!.data) === hex(big)]).toEqual([false, 2, true]);
  });
  it("takes every kind of key file", async () => {
    const xml1 = await Credentials.createRandomKeyFile(1);
    const xml2 = await Credentials.createRandomKeyFile(2);
    for (const key of [xml1, xml2, random(32), utf8(hex(random(32))), utf8("any other file")] as Uint8Array[]) {
      const bytes = await foreign(light, webCred(PW.password, ab(key)));
      expect((await load(bytes, { ...PW, keyFile: key as Bytes })).major).toBe(4);
      await expect(load(bytes, PW)).rejects.toMatchObject({ code: "wrong-key" });
    }
  });
});

describe("our own files", () => {
  it("keeps what it does not know", async () => {
    const k = await made({ extra: [{ id: 12, data: utf8("\0\x01plug") }, { id: 99, data: utf8("future") }], innerExtra: [{ id: 77, data: utf8("inner") }], binaries: [{ flags: 1, data: random(50) }, { flags: 0, data: new Uint8Array(0) }] });
    const back = await load(await saveChecked(k, PW), PW);
    expect(writeXml(back.doc)).toBe(writeXml(k.doc));
    expect([back.extra, back.innerExtra, back.binaries, back.minor]).toEqual([k.extra, k.innerExtra, k.binaries, 1]);
  });
  it("uses fresh random values at each save", async () => {
    const k = await made();
    const [a, b] = [await save(k), await save(k)];
    expect(hex(a.slice(-64))).not.toBe(hex(b.slice(-64)));
  });
  it("leaves no secret readable in the file or in the protected XML", async () => {
    const k = await made({ compressed: false });
    setText([...walk(k.doc.root)].find((e) => attr(e, "Protected"))!, "FINDME-SECRET");
    expect(new TextDecoder("latin1").decode(await save(k))).not.toContain("FINDME");
  });
  it("refuses a wrong password, and every damaged byte", async () => {
    const bytes = await save(await made());
    await expect(load(bytes, { password: "no" })).rejects.toMatchObject({ code: "wrong-key" });
    await expect(load(bytes, { password: "" })).rejects.toMatchObject({ code: "wrong-key" });
    for (let i = 0; i < bytes.length; i += 3) {
      const bad = bytes.slice();
      bad[i]! ^= 0x40;
      await expect(load(bad, PW), `byte ${i}`).rejects.toMatchObject({ name: "VaultError" });
    }
    for (const n of [0, 5, 11, 12, 40, 200, bytes.length - 40, bytes.length - 1]) await expect(load(bytes.slice(0, n), PW), `cut ${n}`).rejects.toMatchObject({ name: "VaultError" });
  }, 60_000);
  it("refuses settings that would freeze the device", async () => {
    for (const [key, value] of [["M", u64(1n << 40n)], ["I", u64(1n << 50n)], ["P", u32(100000)]] as const) {
      const k = await made();
      k.kdf.find((e) => e.key === key)!.value = value;
      await expect(save(k)).rejects.toMatchObject({ code: "too-costly" });
    }
  });
  it("reads the same protected values however they are cut", async () => {
    for (const id of [2, 3]) {
      const key = random(64);
      const whole = (await innerStream(id, key))(new Uint8Array(500));
      const s = await innerStream(id, key);
      expect(hex(concat(...[1, 63, 64, 65, 0, 7, 300].map((n) => s(new Uint8Array(n)))))).toBe(hex(whole));
    }
  });
  it("matches the AES key method done one round at a time", async () => {
    const { ecb } = await import("@noble/ciphers/aes.js");
    const seed = random(32);
    let x = random(32);
    const start = x;
    for (let i = 0; i < 1000; i++) x = ecb(seed, { disablePadding: true }).encrypt(x) as Bytes;
    const { transformKey, sha256 } = await import("./crypt.js");
    expect(hex(await transformKey(start, [{ type: 0x42, key: "$UUID", value: unhex(KDF.aes4) }, { type: 5, key: "R", value: u64(1000n) }, { type: 0x42, key: "S", value: seed }]))).toBe(hex(await sha256(x)));
  });
});

describe("XML", () => {
  it("writes back what it read", () => {
    const s = '<?xml version="1.0"?>\n<!-- a --><A x="1 &amp; &quot;2"><B /> t &lt;é😀 <!-- k --><C><D>1</D></C></A>\n';
    expect(writeXml(parseXml(s))).toBe(s);
  });
  it("keeps odd characters", () => {
    const v = "a\r\nb\rc\td ]]> &amp; <x> \u{1F600}";
    const d = { before: "", root: el("A", v, [["k", "x\n\"y\t"]]), after: "" };
    const back = parseXml(writeXml(d));
    expect([textOf(back.root), attr(back.root, "k")]).toEqual([v, "x\n\"y\t"]);
  });
  it("refuses broken XML and document types", () => {
    for (const s of ["", "<A>", "<A></B>", "<A/><B/>", "x<A/>", "<A a=1/>", '<A a="1" a="2"/>', "<A>&x;</A>", "<A>& b</A>", "<A>&#0;</A>", '<!DOCTYPE A [<!ENTITY x "y">]><A>&x;</A>', "<A>".repeat(300) + "</A>".repeat(300)]) expect(() => parseXml(s), s.slice(0, 20)).toThrow();
  });
  it("finds its way", () => {
    const a = parseXml("<A><B>1</B><C/><B>2</B></A>").root;
    expect([els(a, "B").map(textOf), textOf(child(a, "C")), [...walk(a)].map((e) => e.name)]).toEqual([["1", "2"], "", ["A", "B", "C", "B"]]);
  });
});
