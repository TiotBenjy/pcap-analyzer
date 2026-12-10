import { describe, expect, it } from 'vitest';
import { codePoint, hasInvisible, invisibleKind, MAX_MARKS, needsIsolation, visibleParts, visibleText } from './visibleText';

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
