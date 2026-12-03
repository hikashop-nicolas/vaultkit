export const passwordOptions = { length: 20, lower: true, upper: true, digits: true, symbols: true, similar: false };
const SETS = { lower: "abcdefghijklmnopqrstuvwxyz", upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!#$%&*+-./:;=?@_~" };

/** An even choice below n: values that would favour some results are drawn again. */
export function below(n: number): number {
  const limit = Math.floor(2 ** 32 / n) * n;
  for (;;) {
    const x = crypto.getRandomValues(new Uint32Array(1))[0]!;
    if (x < limit) return x % n;
  }
}

/** A random password with at least one character of each chosen kind. */
export function generate(o: Partial<typeof passwordOptions> = {}): string {
  const p = { ...passwordOptions, ...o };
  const sets = (Object.keys(SETS) as (keyof typeof SETS)[]).filter((k) => p[k]).map((k) => (p.similar ? SETS[k] : SETS[k].replace(/[O0Il1]/g, "")));
  if (!sets.length) sets.push(SETS.lower);
  const all = sets.join("");
  const n = Math.max(p.length, sets.length);
  // Whole passwords are drawn until one fits: placing the required kinds by hand would be less random.
  for (;;) {
    const s = Array.from({ length: n }, () => all[below(all.length)]!).join("");
    if (sets.every((x) => [...x].some((c) => s.includes(c)))) return s;
  }
}
