import { layoutJson } from './json-layout.js';

export interface DiffLine {
  readonly kind: 'same' | 'removed' | 'added';
  readonly text: string;
}

/** `skipped` stands for that many unchanged lines. */
export type DiffRow = DiffLine | { readonly kind: 'skipped'; readonly count: number };

export type BodyDiff =
  | { readonly kind: 'unchanged' }
  /** The bytes differ, but only in whitespace between JSON tokens. */
  | { readonly kind: 'whitespace' }
  | { readonly kind: 'changed'; readonly rows: readonly DiffRow[] };

/** Above this many table cells, the changed region is shown as one block instead of aligned. */
const MAX_CELLS = 4_000_000;

function tagged(kind: DiffLine['kind'], lines: readonly string[]): DiffLine[] {
  return lines.map((text) => ({ kind, text }));
}

/** Longest-common-subsequence diff of the lines that remain after trimming equal ends. */
function diffMiddle(before: readonly string[], after: readonly string[]): DiffLine[] {
  const width = after.length + 1;
  if ((before.length + 1) * width > MAX_CELLS) {
    return [...tagged('removed', before), ...tagged('added', after)];
  }
  // lengths[i * width + j] = LCS length of before[i..] and after[j..].
  const lengths = new Uint32Array((before.length + 1) * width);
  const at = (i: number, j: number) => lengths[i * width + j] ?? 0;
  for (let i = before.length - 1; i >= 0; i -= 1) {
    for (let j = after.length - 1; j >= 0; j -= 1) {
      lengths[i * width + j] =
        before[i] === after[j] ? at(i + 1, j + 1) + 1 : Math.max(at(i + 1, j), at(i, j + 1));
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < before.length && j < after.length) {
    const left = before[i] ?? '';
    const right = after[j] ?? '';
    if (left === right) {
      out.push({ kind: 'same', text: left });
      i += 1;
      j += 1;
    } else if (at(i + 1, j) >= at(i, j + 1)) {
      out.push({ kind: 'removed', text: left });
      i += 1;
    } else {
      out.push({ kind: 'added', text: right });
      j += 1;
    }
  }
  return [...out, ...tagged('removed', before.slice(i)), ...tagged('added', after.slice(j))];
}

export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.split('\n');
  const b = after.split('\n');
  const shortest = Math.min(a.length, b.length);
  let head = 0;
  while (head < shortest && a[head] === b[head]) head += 1;
  let tail = 0;
  while (tail < shortest - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1;
  return [
    ...tagged('same', a.slice(0, head)),
    ...diffMiddle(a.slice(head, a.length - tail), b.slice(head, b.length - tail)),
    ...tagged('same', a.slice(a.length - tail)),
  ];
}

/** Keeps `context` unchanged lines around each change and folds the rest. */
export function foldUnchanged(lines: readonly DiffLine[], context = 3): DiffRow[] {
  const keep = new Set<number>();
  for (const [i, line] of lines.entries()) {
    if (line.kind === 'same') continue;
    for (let k = i - context; k <= i + context; k += 1) keep.add(k);
  }
  const rows: DiffRow[] = [];
  let hidden: DiffLine[] = [];
  const flush = () => {
    // A marker takes as much room as the single line it would hide.
    if (hidden.length > 1) rows.push({ kind: 'skipped', count: hidden.length });
    else rows.push(...hidden);
    hidden = [];
  };
  for (const [i, line] of lines.entries()) {
    if (keep.has(i)) {
      flush();
      rows.push(line);
    } else {
      hidden.push(line);
    }
  }
  flush();
  return rows;
}

/**
 * Compares a captured body with its edit. Two JSON bodies are compared in the same indented layout,
 * so a one-character edit of a compact payload shows as one line rather than the whole body.
 */
export function diffBodies(captured: string, edited: string): BodyDiff {
  if (captured === edited) return { kind: 'unchanged' };
  const before = layoutJson(captured, 'pretty');
  const after = layoutJson(edited, 'pretty');
  if (before !== null && after !== null) {
    if (before === after) return { kind: 'whitespace' };
    return { kind: 'changed', rows: foldUnchanged(diffLines(before, after)) };
  }
  return { kind: 'changed', rows: foldUnchanged(diffLines(captured, edited)) };
}
