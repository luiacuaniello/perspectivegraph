import { readFileSync } from "node:fs";

type Field = { type: string; args: string[] };

// The types and fields of a schema file, as docs/api/schema.graphql writes them.
function read(file: string): Record<string, Record<string, Field>> {
  const text = readFileSync(file, "utf8").replace(/"""[\s\S]*?"""/g, "");
  const types: Record<string, Record<string, Field>> = {};
  for (const [, name, body] of text.matchAll(/^type (\w+) \{([^}]*)\}/gm)) {
    types[name] = {};
    for (const [, field, args, type] of body.matchAll(/^\s*(\w+)(?:\(([^)]*)\))?:\s*\[?(\w+)/gm)) {
      types[name][field] = { type, args: [...(args ?? "").matchAll(/(\w+)\s*:/g)].map((a) => a[1]) };
    }
  }
  return types;
}

// refusals is what an engine with that schema says of a query: a name that it does not know, in
// the engine's own words. It answers a query only when there is none.
export function refusals(file: string, query: string): string[] {
  const types = read(file);
  const words = query.replace(/#.*$/gm, "").match(/\.\.\.|"(?:\\.|[^"\\])*"|[$\w.-]+|[^\s,]/g) ?? [];
  const found: string[] = [];
  let i = 0;

  // The arguments, from "(" to its ")": the names at their first level.
  const args = () => {
    const names: string[] = [];
    let depth = 0;
    do {
      if (/^[([{]$/.test(words[i])) depth++;
      else if (/^[)\]}]$/.test(words[i])) depth--;
      else if (depth === 1 && words[i + 1] === ":") names.push(words[i]);
      i++;
    } while (depth > 0);
    return names;
  };
  // What is asked of a type, from "{" to its "}".
  const ask = (type: string) => {
    for (i++; words[i] !== "}"; ) {
      if (words[i] === "...") {
        i += 2; // a fragment: read where it is written
        continue;
      }
      const name = words[i + 1] === ":" ? words[i + 2] : words[i];
      i += words[i + 1] === ":" ? 3 : 1;
      const field = types[type]?.[name];
      if (types[type] && !field) found.push(`Cannot query field "${name}" on type "${type}".`);
      const given = words[i] === "(" ? args() : [];
      if (field) for (const a of given) if (!field.args.includes(a)) found.push(`Unknown argument "${a}" on field "${name}" of type "${type}".`);
      if (words[i] === "{") ask(field?.type ?? "");
    }
    i++;
  };
  while (i < words.length) {
    if (words[i] === "fragment") {
      const on = words[i + 3];
      i += 4;
      ask(on);
    } else if (words[i] === "(") args();
    else if (words[i] === "{") ask("Query");
    else i++;
  }
  return found;
}
