import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { type Bytes, random, u64 } from "./bytes.js";
import { CIPHER, compositeKey, KDF } from "./crypt.js";
import { type Kdbx, load, newKdf, saveChecked } from "./kdbx.js";
import { attr, parseXml, textOf, walk } from "./xml.js";
import { unhex } from "./bytes.js";

// keepass-rs, an independent program, opens our files and we open what it writes back.
// Build it first: cd check && cargo build --release
const BIN = path.resolve("check/target/release/check");

describe.skipIf(!fs.existsSync(BIN))("keepass-rs", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vaultkit-"));
  const PW = "made-up test only é漢";
  const secret = "p&<>\"é漢 😀".repeat(9);
  const xml = `<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><Generator>x</Generator><DatabaseName>T</DatabaseName><MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name>${[2, 3].map((n) => `<Entry><UUID>AAAAAAAAAAAAAAAAAAAAA${"ABCD"[n]}==</UUID><String><Key>Title</Key><Value>T${n}</Value></String><String><Key>Password</Key><Value Protected="True">${secret.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}${n}</Value></String></Entry>`).join("")}</Group></Root></KeePassFile>`.replace(/AAAAAA([CD])==/g, (_, c: string) => `AAAAAA${c === "C" ? "g" : "w"}==`);
  const passwords = (k: Kdbx): string[] => [...walk(k.doc.root)].filter((e) => attr(e, "Protected")).map(textOf);
  const argond = newKdf(1, 2, 1).map((e) => (e.key === "$UUID" ? { ...e, value: unhex(KDF.argon2d) } : e));

  it("version 3", async () => {
    const cred = { password: PW };
    const kdf: Kdbx["kdf"] = [{ type: 0x42, key: "$UUID", value: unhex(KDF.aes3) }, { type: 5, key: "R", value: u64(60000n) }, { type: 0x42, key: "S", value: random(32) }];
    for (const compressed of [true, false]) {
      const k: Kdbx = { major: 3, minor: 1, cipher: CIPHER.aes, compressed, kdf, extra: [], innerExtra: [], binaries: [{ flags: 0, data: random(50) }, { flags: 1, data: random(70) }], doc: parseXml(xml), key: await compositeKey(cred), strong: null };
      const [a, b] = ["in3.kdbx", "out3.kdbx"].map((f) => path.join(dir, f)) as [string, string];
      fs.writeFileSync(a, await saveChecked(k, cred));
      execFileSync(BIN, [a, b, PW]);
      expect(passwords(await load(new Uint8Array(fs.readFileSync(b)) as Bytes, cred))).toEqual([`${secret}2`, `${secret}3`]);
      expect(() => execFileSync(BIN, [a, b, "wrong"], { stdio: "pipe" })).toThrow();
    }
  });

  for (const [name, over, withKey] of [
    ["AES, Argon2id", {}, false], ["ChaCha20", { cipher: CIPHER.chacha }, false], ["Argon2d, not compressed", { kdf: argond, compressed: false }, false], ["key file", {}, true],
  ] as [string, Partial<Kdbx>, boolean][]) {
    it(name, async () => {
      const keyFile = withKey ? random(32) : null;
      const cred = { password: PW, keyFile };
      const k: Kdbx = { major: 4, minor: 1, cipher: CIPHER.aes, compressed: true, kdf: newKdf(1, 2, 1), extra: [], innerExtra: [], binaries: [], doc: parseXml(xml), key: await compositeKey(cred), strong: null, ...over };
      const [a, b, c] = ["in.kdbx", "out.kdbx", "key"].map((f) => path.join(dir, f)) as [string, string, string];
      fs.writeFileSync(a, await saveChecked(k, cred));
      if (keyFile) fs.writeFileSync(c, keyFile);
      execFileSync(BIN, [a, b, PW, ...(keyFile ? [c] : [])]);
      const back = await load(new Uint8Array(fs.readFileSync(b)) as Bytes, cred);
      expect(passwords(back)).toEqual([`${secret}2`, `${secret}3`]);
      expect(() => execFileSync(BIN, [a, b, "wrong"], { stdio: "pipe" })).toThrow();
    });
  }
});
