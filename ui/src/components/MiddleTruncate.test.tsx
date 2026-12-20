import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import '../i18n';
import { ellipsisGap } from './ellipsisGap';
import { MiddleTruncate } from './MiddleTruncate';

/** A head of `text`, `width` px wide, drawn with 10 px characters and a 10 px ellipsis. */
function head(text: string, width: number): HTMLElement {
  const el = document.createElement('span');
  el.textContent = text;
  document.body.append(el);
  Object.defineProperty(el, 'clientWidth', { value: width });
  Object.defineProperty(el, 'scrollWidth', { value: text.length * 10 });
  el.getBoundingClientRect = () => DOMRect.fromRect({ x: 0, y: 0, width, height: 20 });
  const append = el.append.bind(el);
  el.append = (...nodes: (Node | string)[]) => {
    for (const n of nodes) if (n instanceof HTMLElement) n.getBoundingClientRect = () => DOMRect.fromRect({ width: 10, height: 20 });
    append(...nodes);
  };
  let start = 0;
  vi.spyOn(document, 'createRange').mockImplementation(
    () =>
      ({
        setStart: (_node: Node, offset: number) => {
          start = offset;
        },
        setEnd: () => undefined,
        getBoundingClientRect: () => DOMRect.fromRect({ x: start * 10, width: 10, height: 20 }),
      }) as unknown as Range,
  );
  return el;
}

describe('MiddleTruncate', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = '';
  });

  it('keeps the end of a name and the whole name in its tooltip', () => {
    render(<MiddleTruncate text="capture_00012_20240101.pcapng" />);
    const el = screen.getByTestId('truncatable');
    expect(el).toHaveAttribute('title', 'capture_00012_20240101.pcapng');
    expect(el.lastElementChild).toHaveTextContent('20240101.pcapng');
  });

  it('measures the blank left after the ellipsis of a cut head', () => {
    // 45 px: three characters (30 px) and the ellipsis (10 px) fit, 5 px stay unused.
    expect(ellipsisGap(head('abcdefgh', 45))).toBe(5);
    // Exactly filled: no blank.
    expect(ellipsisGap(head('abcdefgh', 40))).toBe(0);
  });

  it('measures nothing for a head that is not cut', () => {
    const el = document.createElement('span');
    el.textContent = 'short';
    Object.defineProperty(el, 'clientWidth', { value: 100 });
    Object.defineProperty(el, 'scrollWidth', { value: 50 });
    expect(ellipsisGap(el)).toBe(0);
  });
});
