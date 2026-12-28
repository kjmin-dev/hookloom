/** Whitespace JSON allows between tokens. */
const WHITESPACE = new Set([' ', '\t', '\n', '\r']);

export type JsonLayout = 'pretty' | 'compact';

/** End index (exclusive) of the string literal that opens at `start`. */
function stringEnd(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
  return i + 1;
}

/** Splits valid JSON into its tokens, verbatim: strings, scalars and punctuation. */
function tokenize(text: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < text.length) {
    const ch = text.charAt(i);
    if (WHITESPACE.has(ch)) {
      i += 1;
    } else if (ch === '"') {
      const end = stringEnd(text, i);
      tokens.push(text.slice(i, end));
      i = end;
    } else if ('{}[],:'.includes(ch)) {
      tokens.push(ch);
      i += 1;
    } else {
      const start = i;
      while (i < text.length && !WHITESPACE.has(text.charAt(i)) && !',]}'.includes(text.charAt(i)))
        i += 1;
      tokens.push(text.slice(start, i));
    }
  }
  return tokens;
}

/**
 * Changes only the whitespace between JSON tokens, or returns `null` when `text` is not JSON.
 *
 * `JSON.stringify(JSON.parse(text))` would also rewrite numbers (`1.0`, 64-bit IDs), escapes and
 * duplicate keys, which would send a payload the provider never could.
 */
export function layoutJson(text: string, layout: JsonLayout): string | null {
  try {
    JSON.parse(text);
  } catch {
    return null;
  }
  const tokens = tokenize(text);
  if (layout === 'compact') return tokens.join('');

  let out = '';
  let depth = 0;
  const newline = () => `\n${'  '.repeat(depth)}`;
  for (const [i, token] of tokens.entries()) {
    const previous = tokens[i - 1];
    if (token === '}' || token === ']') {
      depth -= 1;
      if (previous !== '{' && previous !== '[') out += newline();
      out += token;
    } else {
      if (previous === '{' || previous === '[' || previous === ',') out += newline();
      out += token === ':' ? ': ' : token;
      if (token === '{' || token === '[') depth += 1;
    }
  }
  return out;
}
