import { describe, expect, it } from 'vitest';
import {
  codePoint,
  hasInvisible,
  invisibleKind,
  MAX_MARKS,
  needsIsolation,
  trimSpaces,
  visibleMiddle,
  visibleParts,
  visibleText,
  visibleWithin,
} from './visibleText';

describe('visibleText', () => {
  it('leaves ordinary text unchanged', () => {
    for (const s of ['', 'plain', 'www.example.test', 'GET /index.html?q=1 HTTP/1.1', 'tab\tok', 'caf\u00e9, na\u00efve', '12\u202f345\u00a0o']) {
      expect(visibleText(s)).toBe(s);
      expect(hasInvisible(s)).toBe(false);
    }
  });

  it('writes bidirectional controls as their code point, like the reports', () => {
    expect(visibleText('invoice\u202efdp.exe')).toBe('invoice[U+202E]fdp.exe');
    for (const c of ['\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\u200e', '\u200f', '\u061c']) {
      const code = c.codePointAt(0) ?? 0;
      expect(visibleText(`a${c}b`)).toBe(`a[${codePoint(code)}]b`);
      expect(invisibleKind(code)).toBe('bidi');
    }
  });

  it('writes zero-width and other invisible characters', () => {
    for (const c of ['\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad', '\u034f', '\u180e', '\u3164', '\ufe0f', '\u{e0041}', '\u{e0100}']) {
      const code = c.codePointAt(0) ?? 0;
      expect(visibleText(`a${c}b`)).toBe(`a[${codePoint(code)}]b`);
      expect(invisibleKind(code)).toBe('format');
    }
    expect(codePoint(0xe0041)).toBe('U+E0041');
  });

  it('writes C0 and C1 controls, tab excepted', () => {
    expect(visibleText('a\u0000b\nc')).toBe('a[U+0000]b[U+000A]c');
    expect(visibleText('\u001b[31mred')).toBe('[U+001B][31mred');
    expect(visibleText('a\u007fb\u0085c\u009fd')).toBe('a[U+007F]b[U+0085]c[U+009F]d');
    expect(visibleText('line\u2028sep')).toBe('line[U+2028]sep');
    expect(invisibleKind(0)).toBe('control');
    expect(invisibleKind(0x85)).toBe('control');
  });

  it('keeps line breaks of a multiline text, but not a lone carriage return', () => {
    expect(visibleText('a\r\nb\nc', { multiline: true })).toBe('a\r\nb\nc');
    expect(visibleText('a\rb', { multiline: true })).toBe('a[U+000D]b');
    expect(visibleText('a\r\n', { multiline: false })).toBe('a[U+000D][U+000A]');
  });

  it('never cuts surrogate pairs nor changes emoji and right-to-left letters', () => {
    expect(visibleText('\u{1f600} ok \u{1f468}\u200d\u{1f469}')).toBe('\u{1f600} ok \u{1f468}[U+200D]\u{1f469}');
    expect(visibleText('\u{1d11e}\u{10400}')).toBe('\u{1d11e}\u{10400}');
    expect(visibleText('\u05e9\u05dc\u05d5\u05dd.exe')).toBe('\u05e9\u05dc\u05d5\u05dd.exe');
    expect(needsIsolation('\u05e9\u05dc\u05d5\u05dd.exe')).toBe(true);
    expect(needsIsolation('plain')).toBe(false);
  });

  it('stays fast on long hostile text', () => {
    const long = `${'a'.repeat(500_000)}\u202e${'\u200b'.repeat(100_000)}`;
    const start = performance.now();
    const shown = visibleText(long);
    const parts = visibleParts(long);
    expect(performance.now() - start).toBeLessThan(2000);
    expect(shown.endsWith('[U+200B]')).toBe(true);
    expect(parts).toEqual(['a'.repeat(500_000), { code: 0x202e, count: 1 }, { code: 0x200b, count: 100_000 }]);
  });
});

describe('visibleParts', () => {
  it('returns ordinary text as one part', () => {
    expect(visibleParts('plain')).toEqual(['plain']);
    expect(visibleParts('')).toEqual([]);
  });

  it('cuts the text around marks and groups runs of the same character', () => {
    expect(visibleParts('a\u202eb\u200b\u200b\u200bc\u200b\u200c')).toEqual([
      'a',
      { code: 0x202e, count: 1 },
      'b',
      { code: 0x200b, count: 3 },
      'c',
      { code: 0x200b, count: 1 },
      { code: 0x200c, count: 1 },
    ]);
    expect(visibleParts('a\r\nb\u0007', { multiline: true })).toEqual(['a\r\nb', { code: 7, count: 1 }]);
  });

  it('bounds the number of marks', () => {
    const hostile = '\u200b\u200c'.repeat(MAX_MARKS);
    const parts = visibleParts(hostile);
    const marks = parts.filter((p) => typeof p !== 'string');
    expect(marks).toHaveLength(MAX_MARKS);
    expect(parts.at(-1)).toBe('[U+200B][U+200C]'.repeat(MAX_MARKS / 2));
  });
});

describe('visibleWithin and visibleMiddle', () => {
  it('return the shown text when it fits', () => {
    expect(visibleWithin('short', 24)).toBe('short');
    expect(visibleMiddle('a\u202eb', 24)).toBe('a[U+202E]b');
  });

  it('never cut inside a code point notation', () => {
    // `ab[U+202E]cd` is 12 characters: a bound of 8 leaves `ab` and the ellipsis, not `ab[U+20…`.
    expect(visibleWithin('ab\u202ecd', 8)).toBe('ab\u2026');
    expect(visibleWithin('ab\u202ecd', 11)).toBe('ab[U+202E]\u2026');
    const middle = visibleMiddle(`${'\u200b'.repeat(6)}x`, 19);
    expect(middle).toBe('[U+200B]\u2026[U+200B]x');
    for (const s of [visibleWithin('\u202e'.repeat(40), 30), visibleMiddle('\u2066'.repeat(40), 30)]) {
      expect(s.replace('\u2026', '')).toMatch(/^(\[U\+[0-9A-F]{4}\])*$/);
    }
  });

  it('never cut a surrogate pair and stay within the bound in code points', () => {
    const emoji = '\u{1F600}'.repeat(30);
    const cut = visibleWithin(emoji, 10);
    expect(Array.from(cut)).toHaveLength(10);
    expect(cut).toBe(`${'\u{1F600}'.repeat(9)}\u2026`);
    const middle = visibleMiddle(emoji, 9);
    expect(middle).toBe(`${'\u{1F600}'.repeat(4)}\u2026${'\u{1F600}'.repeat(4)}`);
  });

  it('trimSpaces keeps invisible characters at the ends', () => {
    expect(trimSpaces('  name\t')).toBe('name');
    expect(trimSpaces('\ufeffname\n')).toBe('\ufeffname\n');
  });
});
