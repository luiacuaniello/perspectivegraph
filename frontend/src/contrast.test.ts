import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// slate-400 cannot carry small text in either theme at WCAG 2.2 AA (1.4.3, 4.5:1): it
// measured 2.6:1 on the light panel and 3.8:1 on the dark one, found by running axe-core
// against the public demo. It stays for borders and fills; text starts at slate-500.
// This holds the line for components that do not exist yet, which no audit of today's
// pages can.
const sources = import.meta.glob<string>("./**/*.{ts,tsx}", { query: "?raw", import: "default", eager: true });
// Read from disk: vitest.config.ts sets css: false, so an imported stylesheet arrives
// empty; and under jsdom import.meta.url is not a file URL. Vitest runs from the frontend
// root, here and in CI.
const stylesheet = readFileSync(join(process.cwd(), "src", "index.css"), "utf8");

describe("text contrast", () => {
  it("never sets text in slate-400", () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !path.endsWith("contrast.test.ts"))
      .flatMap(([path, src]) =>
        src.split("\n").flatMap((line, i) => (/\btext-slate-400\b/.test(line) ? [`${path}:${i + 1}`] : [])),
      );
    expect(offenders, "use text-slate-500 or darker; slate-400 fails 4.5:1 as text").toEqual([]);
  });

  // Coloured text is set in the -600/-700/-800 shades, which read well on light surfaces
  // and not at all on dark ones: a falco badge in text-indigo-700 measured 1.84:1 in the
  // dark theme, because index.css lightened amber, red, emerald and teal but nobody had
  // added indigo. Every shade used for text needs its dark-theme override.
  it("gives every dark text shade a dark-theme override", () => {
    const css = stylesheet;
    const used = new Set(
      Object.entries(sources)
        .filter(([path]) => !path.endsWith("contrast.test.ts"))
        .flatMap(([, src]) => [...src.matchAll(/\btext-([a-z]+-(?:600|700|800))\b/g)].map((m) => m[1]))
        .filter((shade) => !shade.startsWith("slate-")),
    );
    const missing = [...used].filter((shade) => !css.includes(`.dark [class*="text-${shade}"]`)).sort();
    expect(missing, "add a .dark [class*=\"text-<shade>\"] rule in index.css").toEqual([]);
  });

  // Three failures an audit of the public demo could not see, because they need a writable
  // instance or a calibration state the demo's data does not reach. axe against a local
  // instance measured them for 1.25: white on the accent fill (2.15:1 in the dark theme,
  // whose accent is light), -600 text on white (emerald 3.65:1, amber 3.19:1), and
  // amber-700 on the amber tint (4.48:1).
  it("keeps the colour pairs that failed out of the sources", () => {
    const rules: [RegExp, string][] = [
      [/\bbg-accent\b(?![/\w-])[^"`]*\btext-white\b/, "text on the accent fill is text-panel: white fails on the dark theme's accent"],
      [/\btext-(?:emerald|amber)-600\b/, "use the -700 shade: -600 fails 4.5:1 on white"],
      [/\bbg-amber-500\/1[05]\b[^"`]*\btext-amber-700\b/, "text on the amber tint is amber-800: amber-700 measured 4.48:1 on a card, 4.25:1 on the page"],
    ];
    const offenders = Object.entries(sources)
      .filter(([path]) => !path.endsWith("contrast.test.ts"))
      .flatMap(([path, src]) =>
        src.split("\n").flatMap((line, i) =>
          rules.filter(([re]) => re.test(line)).map(([, why]) => `${path}:${i + 1} - ${why}`),
        ),
      );
    expect(offenders).toEqual([]);
  });

  // The classes above say which colours; what is read is their composition. A line of the routes
  // list is a tint over the panel, and a suppressed one was drawn at 60% opacity on top of that:
  // 2.41:1 for its status.
  it("keeps a line of the routes list readable on each of its grounds", () => {
    type RGB = number[];
    const list = sources["./components/AttackPathList.tsx"];
    expect(list, "an opacity lowers the contrast of all it holds").not.toMatch(/\bopacity-\d/);

    const theme = (selector: string) => {
      const block = stylesheet.slice(stylesheet.indexOf(`\n${selector} {`)).split("\n}")[0];
      return new Map(Array.from(block.matchAll(/--c-([\w-]+): (\d+) (\d+) (\d+);/g), (m) => [m[1], m.slice(2).map(Number)]));
    };
    const light = theme(":root");
    const over = (top: RGB, alpha: number, ground: RGB) => top.map((c, i) => c * alpha + ground[i] * (1 - alpha));
    const luminance = (c: RGB) =>
      c.map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4)).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const ratio = (a: RGB, b: RGB) => {
      const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
      return (hi + 0.05) / (lo + 0.05);
    };
    // Chosen, and under the pointer: read from the line itself, so a stronger tint is measured too.
    const tints = Array.from(list.matchAll(/"(?:hover:)?bg-(accent|panel-2)\/(\d+)/g), (m) => [m[1], Number(m[2]) / 100] as const);
    expect(tints.map(([colour]) => colour).sort()).toEqual(["accent", "panel-2"]);

    const faint: string[] = [];
    for (const [name, colours] of [["light", light], ["dark", new Map([...light, ...theme(".dark")])]] as const) {
      const panel = colours.get("panel")!;
      const grounds = [["panel", panel] as const, ...tints.map(([c, alpha]) => [`${c} tint`, over(colours.get(c)!, alpha, panel)] as const)];
      for (const [on, ground] of grounds) {
        for (const text of ["muted", "slate-500", "slate-600", "slate-700", "slate-900", "flag", "status-new", "status-triaged", "status-fixing"]) {
          const r = ratio(colours.get(text)!, ground);
          if (r < 4.5) faint.push(`${text} on the ${on}, ${name}: ${r.toFixed(2)}`);
        }
      }
    }
    expect(faint).toEqual([]);
  });

  // A touch screen has no hover: a button that waits for one is never seen there, and is
  // pressed all the same by a finger that meant what is under it.
  it("shows on a touch screen what appears under the pointer elsewhere", () => {
    const hidden = Object.entries(sources)
      .filter(([path]) => !path.endsWith("contrast.test.ts"))
      .flatMap(([path, src]) =>
        src.split("\n").flatMap((line, i) =>
          /\bopacity-0\b/.test(line) && /\bgroup-hover\b/.test(line) && !line.includes("pointer-coarse:opacity-100") ? [`${path}:${i + 1}`] : [],
        ),
      );
    expect(hidden, "add pointer-coarse:opacity-100").toEqual([]);
  });

  it("actually reads the sources it guards", () => {
    // An empty glob would make the check above pass vacuously.
    expect(Object.keys(sources).length).toBeGreaterThan(20);
    expect(stylesheet).toContain('.dark [class*="text-');
  });
});
