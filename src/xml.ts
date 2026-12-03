import { VaultError } from "./errors.js";

// A small strict XML reader and writer that keeps everything: unknown elements, attributes, comments
// and spaces. No document types or custom entities, so nothing in a file can expand or be fetched.

export interface El {
  name: string;
  attrs: [string, string][];
  kids: Node[];
}
/** `raw` is a comment or processing instruction, as written. */
export type Node = El | { text: string } | { raw: string };
export interface Doc {
  before: string;
  root: El;
  after: string;
}

const MAX_DEPTH = 200;
const bad = (): never => {
  throw new VaultError("damaged", "the file's XML is not well formed");
};

export const isEl = (n: Node): n is El => "name" in n;

const ENT: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
function decode(s: string): string {
  return s.replace(/&([^;&]*);?/g, (m, e: string) => {
    if (!m.endsWith(";")) return bad();
    if (ENT[e] !== undefined) return ENT[e];
    const n = /^#x[0-9a-f]+$/i.test(e) ? parseInt(e.slice(2), 16) : /^#\d+$/.test(e) ? Number(e.slice(1)) : NaN;
    if (!(n > 0 && n <= 0x10ffff) || (n >= 0xd800 && n <= 0xdfff)) return bad();
    return String.fromCodePoint(n);
  });
}

export function parseXml(s: string): Doc {
  let at = s.charCodeAt(0) === 0xfeff ? 1 : 0;
  const until = (mark: string): string => {
    const i = s.indexOf(mark, at);
    if (i < 0) return bad();
    const out = s.slice(at, i + mark.length);
    at = i + mark.length;
    return out;
  };
  const misc = (): string => {
    const from = at;
    for (;;) {
      const m = /^\s*/.exec(s.slice(at, at + 4096))![0];
      at += m.length;
      if (m.length === 4096) continue;
      if (s.startsWith("<?", at)) until("?>");
      else if (s.startsWith("<!--", at)) until("-->");
      else return s.slice(from, at);
    }
  };
  const before = misc();
  const tag = /<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_:][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/y;
  const open = (): [El, boolean] => {
    tag.lastIndex = at;
    const m = tag.exec(s);
    if (!m) return bad();
    at = tag.lastIndex;
    const attrs: [string, string][] = [];
    for (const a of m[2]!.matchAll(/([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs.push([a[1]!, decode(a[2] ?? a[3] ?? "")]);
    if (new Set(attrs.map((a) => a[0])).size !== attrs.length) return bad();
    return [{ name: m[1]!, attrs, kids: [] }, m[3] === "/"];
  };
  const [root, empty] = open();
  const stack: El[] = empty ? [] : [root];
  while (stack.length) {
    const top = stack[stack.length - 1]!;
    if (at >= s.length) return bad();
    if (s[at] !== "<") {
      const i = s.indexOf("<", at);
      if (i < 0) return bad();
      top.kids.push({ text: decode(s.slice(at, i).replace(/\r\n?/g, "\n")) });
      at = i;
    } else if (s.startsWith("</", at)) {
      const m = /^<\/([^\s>]+)\s*>$/.exec(until(">"));
      if (!m || m[1] !== top.name) return bad();
      stack.pop();
    } else if (s.startsWith("<![CDATA[", at)) top.kids.push({ text: until("]]>").slice(9, -3) });
    else if (s.startsWith("<!--", at)) top.kids.push({ raw: until("-->") });
    else if (s.startsWith("<?", at)) top.kids.push({ raw: until("?>") });
    else {
      const [el, closed] = open();
      top.kids.push(el);
      if (!closed && stack.push(el) > MAX_DEPTH) return bad();
    }
  }
  const after = misc();
  if (at !== s.length) return bad();
  return { before: before.replace(/^﻿/, ""), root, after };
}

// XML 1.0 cannot hold these at all; other programs refuse the whole file.
const ILLEGAL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;
export const cleanText = (s: string): string => s.replace(ILLEGAL, "");

// A bare carriage return would be read back as a line feed, and spaces in attributes would be folded.
const escText = (s: string): string => cleanText(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#xD;");
const escAttr = (s: string): string => escText(s).replace(/"/g, "&quot;").replace(/\t/g, "&#x9;").replace(/\n/g, "&#xA;");

export function writeEl(e: El): string {
  const head = `<${e.name}${e.attrs.map(([k, v]) => ` ${k}="${escAttr(v)}"`).join("")}`;
  if (!e.kids.length) return `${head} />`;
  return `${head}>${e.kids.map((k) => (isEl(k) ? writeEl(k) : "raw" in k ? k.raw : escText(k.text))).join("")}</${e.name}>`;
}
export const writeXml = (d: Doc): string => d.before + writeEl(d.root) + d.after;

export const el = (name: string, content?: string | El[], attrs: [string, string][] = []): El => ({ name, attrs, kids: content === undefined || content === "" ? [] : typeof content === "string" ? [{ text: content }] : content });
export const els = (e: El, name?: string): El[] => e.kids.filter((k): k is El => isEl(k) && (!name || k.name === name));
export const child = (e: El, name: string): El | undefined => els(e, name)[0];
export const textOf = (e: El | undefined): string => e?.kids.map((k) => ("text" in k ? k.text : "")).join("") ?? "";
export const setText = (e: El, s: string): void => {
  e.kids = s === "" ? [] : [{ text: s }];
};
export const attr = (e: El, name: string): string | undefined => e.attrs.find((a) => a[0] === name)?.[1];
export function setAttr(e: El, name: string, v: string | null): void {
  e.attrs = e.attrs.filter((a) => a[0] !== name);
  if (v !== null) e.attrs.push([name, v]);
}
/** Every element in the order of the document. */
export function* walk(e: El): Generator<El> {
  const stack: El[] = [e];
  while (stack.length) {
    const x = stack.pop()!;
    yield x;
    for (let i = x.kids.length - 1; i >= 0; i--) {
      const k = x.kids[i]!;
      if (isEl(k)) stack.push(k);
    }
  }
}
