// Text of a capture made visible (ADR-048): characters that change how a text displays without
// being seen (controls, bidirectional overrides and isolates, zero-width characters) are written
// as their code point, so that a name or a URL never displays as something else than its value
// (a right-to-left override turning `invoice<U+202E>fdp.exe` into `invoiceexe.pdf`). Same set as
// the reports (`crates/netsift-report/src/text.rs`), plus the line and paragraph separators, which
// break a one-line cell. Only the display changes: a copy always takes the raw value.

/**
 * Invisible characters, as in `text.rs`: C0 and C1 controls (tab excepted), soft hyphen,
 * combining grapheme joiner, Arabic letter mark, Hangul fillers, Mongolian vowel separator,
 * zero-width characters and LRM/RLM, line and paragraph separators, bidirectional embeddings,
 * overrides and isolates, word joiner and invisible operators, variation selectors, byte order
 * mark, tag characters.
 */
const INVISIBLE_SOURCE =
  '[\\u0000-\\u0008\\u000a-\\u001f\\u007f-\\u009f\\u00ad\\u034f\\u061c\\u115f\\u1160\\u180e\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\u3164\\ufe00-\\ufe0f\\ufeff\\uffa0\\u{e0000}-\\u{e007f}\\u{e0100}-\\u{e01ef}]';

// Combining characters (U+034F, variation selectors) are matched alone on purpose.
// eslint-disable-next-line no-misleading-character-class
const INVISIBLE = new RegExp(INVISIBLE_SOURCE, 'u');
// eslint-disable-next-line no-misleading-character-class
const INVISIBLE_ALL = new RegExp(INVISIBLE_SOURCE, 'gu');

/** Letters written right to left (Hebrew, Arabic, Syriac, Thaana, N'Ko... and their presentation forms). */
const RIGHT_TO_LEFT = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe\u{10800}-\u{10fff}\u{1e800}-\u{1efff}]/u;

/** Beyond this many marks, the rest of a text is shown as `[U+XXXX]` text (bounded DOM). */
export const MAX_MARKS = 100;

export interface VisibleOptions {
  /**
   * Text shown on several lines (a raw message in a `<pre>`): line feeds and the carriage return
   * of a CRLF stay as they are. A lone carriage return is still shown.
   */
  multiline?: boolean;
}

/** `U+202E`, `U+E0041`: the code point in upper-case hexadecimal, at least four digits. */
export function codePoint(code: number): string {
  return `U+${code.toString(16).toUpperCase().padStart(4, '0')}`;
}

/** Kind of an invisible character, for the tooltip of its mark. */
export type InvisibleKind = 'bidi' | 'control' | 'format';

export function invisibleKind(code: number): InvisibleKind {
  if (code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) return 'control';
  if (code === 0x061c || code === 0x200e || code === 0x200f || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) {
    return 'bidi';
  }
  return 'format';
}

/** True when `c` (one code point) at `index` of `text` is kept as is: a line break of a multiline text. */
function kept(c: string, index: number, text: string, multiline: boolean): boolean {
  if (!multiline) return false;
  return c === '\n' || (c === '\r' && text.charCodeAt(index + 1) === 0x0a);
}

/** True when the text has a character that `visibleText` would rewrite. */
export function hasInvisible(text: string): boolean {
  return INVISIBLE.test(text);
}

/** True when the text needs care to display as its value: invisible characters or right-to-left letters. */
export function needsIsolation(text: string): boolean {
  return INVISIBLE.test(text) || RIGHT_TO_LEFT.test(text);
}

/**
 * The text with every invisible character written `[U+XXXX]`, as in the reports: for the places
 * that only take plain text (`title`, `aria-label`, `alt`, chart labels, canvas). Ordinary text
 * is returned unchanged (same string).
 */
export function visibleText(text: string, options: VisibleOptions = {}): string {
  if (!INVISIBLE.test(text)) return text;
  const multiline = options.multiline === true;
  return text.replace(INVISIBLE_ALL, (c: string, index: number) => (kept(c, index, text, multiline) ? c : `[${codePoint(c.codePointAt(0) ?? 0)}]`));
}

/** One piece of a text to display: plain text, or a run of `count` identical invisible characters. */
export type VisiblePart = string | { code: number; count: number };

/**
 * The text cut into plain runs and marks (one per run of identical invisible characters), for
 * `CaptureText`. After `MAX_MARKS` marks, the rest is one plain run written by `visibleText`.
 */
export function visibleParts(text: string, options: VisibleOptions = {}): VisiblePart[] {
  const multiline = options.multiline === true;
  const parts: VisiblePart[] = [];
  let plain = '';
  let marks = 0;
  let last = 0;
  for (const match of text.matchAll(INVISIBLE_ALL)) {
    const c = match[0];
    const index = match.index;
    plain += text.slice(last, index);
    last = index + c.length;
    if (kept(c, index, text, multiline)) {
      plain += c;
      continue;
    }
    const code = c.codePointAt(0) ?? 0;
    const previous = parts.at(-1);
    if (plain === '' && previous !== undefined && typeof previous !== 'string' && previous.code === code) {
      previous.count += 1;
      continue;
    }
    if (marks === MAX_MARKS) {
      plain += visibleText(text.slice(index), options);
      last = text.length;
      break;
    }
    if (plain !== '') parts.push(plain);
    plain = '';
    parts.push({ code, count: 1 });
    marks += 1;
  }
  plain += text.slice(last);
  if (plain !== '') parts.push(plain);
  return parts;
}

/** One code point as `visibleText` shows it: itself, or `[U+XXXX]`. */
function shown(c: string): string {
  return INVISIBLE.test(c) ? `[${codePoint(c.codePointAt(0) ?? 0)}]` : c;
}

/** Length in code points of a shown piece (`[U+XXXX]` is ASCII). */
function pieceLength(piece: string): number {
  return piece.length > 2 ? piece.length : 1;
}

/** True when `text` has at most `max` code points (stops counting past `max`). */
function fits(text: string, max: number): boolean {
  if (text.length <= max) return true;
  let n = 0;
  for (let i = 0; i < text.length; i += 1) {
    const unit = text.charCodeAt(i);
    // A low surrogate ends a code point already counted.
    if (unit < 0xdc00 || unit > 0xdfff) n += 1;
    if (n > max) return false;
  }
  return true;
}

/** Leading or trailing ordinary spaces (an invisible character is never trimmed: it stays shown). */
const SPACES = /^[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]+|[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]+$/gu;

/** The text without its leading and trailing ordinary spaces; unlike `trim`, invisible characters stay. */
export function trimSpaces(text: string): string {
  return text.replace(SPACES, '');
}

/**
 * `visibleText`, bounded to `max` code points (as `visible_within` in `text.rs`): a cut ends with
 * an ellipsis and never falls inside a `[U+XXXX]` nor a surrogate pair.
 */
export function visibleWithin(text: string, max: number): string {
  const all = visibleText(text);
  if (fits(all, max)) return all;
  let out = '';
  let count = 0;
  for (const c of text) {
    const piece = shown(c);
    const n = pieceLength(piece);
    // Room left for the piece and the ellipsis.
    if (count + n + 1 > max) break;
    out += piece;
    count += n;
  }
  return `${out}…`;
}

/**
 * `visibleText`, bounded to `max` code points by a cut in the middle (`ECDHE_ECDSA…GCM_SHA256`),
 * never inside a `[U+XXXX]` nor a surrogate pair.
 */
export function visibleMiddle(text: string, max: number): string {
  const all = visibleText(text);
  if (fits(all, max)) return all;
  const pieces = Array.from(text, shown);
  const tailRoom = Math.floor((max - 1) / 2);
  const headRoom = max - 1 - tailRoom;
  let head = '';
  let count = 0;
  for (const piece of pieces) {
    const n = pieceLength(piece);
    if (count + n > headRoom) break;
    head += piece;
    count += n;
  }
  let tail = '';
  count = 0;
  for (let i = pieces.length - 1; i >= 0; i -= 1) {
    const piece = pieces.at(i) ?? '';
    const n = pieceLength(piece);
    if (count + n > tailRoom) break;
    tail = piece + tail;
    count += n;
  }
  return `${head}…${tail}`;
}
