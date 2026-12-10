import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import '../../i18n';
import { ChordDiagram } from './ChordDiagram';

const HOSTILE = 'invoice\u202efdp.example.test';

const nodes = [
  { label: HOSTILE, color: '#336699', detail: 'LAN' },
  { label: '192.0.2.10', color: '#993366', detail: 'Public' },
];
const matrix = [
  [0, 4096],
  [1024, 0],
];

describe('ChordDiagram', () => {
  it('marks the invisible characters of a captured name in its tooltip and accessible name', () => {
    const { container } = render(<ChordDiagram matrix={matrix} nodes={nodes} width={600} ariaLabel="Traffic between hosts" />);
    // The accessible name of the arc is plain text: the override is written as its code point.
    const arc = screen.getByRole('button', { name: 'invoice[U+202E]fdp.example.test, LAN' });
    fireEvent.focus(arc);
    const tooltip = screen.getByRole('tooltip');
    expect(tooltip.querySelector('[data-invisible="U+202E"]')).not.toBeNull();
    expect(tooltip.textContent).toContain('invoiceU+202Efdp.example.test');
    // The raw override is nowhere in the diagram (labels, tooltip, attributes).
    expect(container.innerHTML).not.toContain('\u202e');
  });

  it('isolates each name of a ribbon tooltip on its own', () => {
    const { container } = render(<ChordDiagram matrix={matrix} nodes={nodes} width={600} ariaLabel="Traffic between hosts" />);
    const ribbon = container.querySelector('g path');
    const svg = container.querySelector('svg');
    if (ribbon === null || svg === null) throw new Error('no ribbon');
    fireEvent.pointerEnter(ribbon);
    fireEvent.pointerMove(svg, { clientX: 10, clientY: 10 });
    const lines = screen.getByRole('tooltip').children;
    expect(lines).toHaveLength(2);
    const first = lines[0] as HTMLElement;
    expect(first.textContent).toMatch(/^invoiceU\+202Efdp\.example\.test to 192\.0\.2\.10: /);
    // The hostile name is isolated alone, not with the rest of the sentence.
    const isolated = first.querySelector('[dir="ltr"]');
    expect(isolated?.textContent).toBe('invoiceU+202Efdp.example.test');
    expect((lines[1] as HTMLElement).textContent).toMatch(/^192\.0\.2\.10 to invoiceU\+202Efdp\.example\.test: /);
    expect(container.innerHTML).not.toContain('\u202e');
  });
});
