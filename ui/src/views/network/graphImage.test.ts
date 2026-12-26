import { describe, expect, it } from 'vitest';
import { drawScene, type GraphScene, sceneToSvg, xmlEscape } from './graphImage';

const scene = (labels: GraphScene['labels'] = [{ x: 40, y: 24, text: 'files.example.test' }]): GraphScene => ({
  width: 640,
  height: 420,
  background: '#ffffff',
  ring: '#27272a',
  label: { color: '#27272a', halo: '#ffffff', font: '"Inter Variable", sans-serif', size: 12, weight: '500' },
  edges: [{ x1: 10, y1: 20, x2: 300.456, y2: 200, color: '#d4d4d8', width: 1.5 }],
  nodes: [
    { x: 10, y: 20, r: 6, color: '#2563eb', highlighted: false },
    { x: 300.456, y: 200, r: 12, color: '#d97706', highlighted: true },
  ],
  labels,
  title: 'Communication graph: 2 nodes, 1 links',
});

/** Drawing calls recorded by the fake 2D context. */
const DRAW = { fillRect: 1, beginPath: 1, moveTo: 1, lineTo: 1, stroke: 1, arc: 1, fill: 1, strokeText: 1, fillText: 1 };

/** Elements and attributes the API accepts (crates/netsift-api/src/graph_images.rs). */
const ELEMENTS = new Set(['svg', 'g', 'rect', 'line', 'circle', 'text', 'title', 'desc']);
const ATTRIBUTES = new Set([
  'xmlns', 'width', 'height', 'viewBox', 'role', 'aria-label', 'x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'fill',
  'stroke', 'stroke-width', 'stroke-linejoin', 'stroke-linecap', 'font-family', 'font-size', 'font-weight', 'paint-order',
  'text-anchor',
]);

function checkMarkup(svg: string): void {
  for (const tag of svg.matchAll(/<([^>]*)>/g)) {
    const body = (tag[1] ?? '').replace(/\/$/, '');
    if (body.startsWith('/')) {
      expect(ELEMENTS).toContain(body.slice(1));
      continue;
    }
    const [name = '', ...rest] = body.split(/\s+/);
    expect(ELEMENTS).toContain(name);
    for (const attr of rest.join(' ').matchAll(/([^\s=]+)="([^"]*)"/g)) {
      expect(ATTRIBUTES).toContain(attr[1]);
      expect(attr[2]?.toLowerCase()).not.toMatch(/url\(|javascript:/);
    }
  }
}

describe('graph image', () => {
  it('writes the scene as an SVG with only the markup the API accepts', () => {
    const svg = sceneToSvg(scene());
    expect(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg" width="640" height="420"')).toBe(true);
    expect(svg).toContain('<title>Communication graph: 2 nodes, 1 links</title>');
    expect(svg).toContain('<line x1="10" y1="20" x2="300.46" y2="200" stroke="#d4d4d8" stroke-width="1.5"/>');
    expect(svg).toContain('<circle cx="300.46" cy="200" r="12" fill="#d97706" stroke="#27272a" stroke-width="2"/>');
    expect(svg).toContain('<text x="40" y="24">files.example.test</text>');
    expect(svg).toContain('font-family="&quot;Inter Variable&quot;, sans-serif"');
    checkMarkup(svg);
  });

  it('escapes the labels of the capture and makes their invisible characters visible', () => {
    const svg = sceneToSvg(
      scene([
        { x: 1, y: 2, text: '<script>alert(1)</script>' },
        { x: 1, y: 2, text: 'a" onload="x' },
        { x: 1, y: 2, text: 'invoice\u202efdp.exe' },
        { x: 1, y: 2, text: 'bad\ud800' },
      ]),
    );
    expect(svg).not.toContain('<script');
    expect(svg).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(svg).toContain('a&quot; onload=&quot;x');
    expect(svg).toContain('invoice[U+202E]fdp.exe');
    expect(svg).toContain('>bad</text>');
    checkMarkup(svg);
    expect(xmlEscape("&'")).toBe('&amp;&apos;');
  });

  it('never writes a color it was not given as a hex value', () => {
    const s = scene();
    s.edges = s.edges.map((e) => ({ ...e, color: 'url(https://example.test/x)' }));
    const svg = sceneToSvg(s);
    expect(svg).not.toContain('url(');
    expect(svg).toContain('stroke="#737373"');
  });

  it('draws the same scene on a canvas', () => {
    const calls: string[] = [];
    const ctx = new Proxy(
      {},
      {
        get: (_t, key: string) => (key in DRAW ? (...args: unknown[]) => calls.push(`${key}(${args.join(',')})`) : undefined),
        set: () => true,
      },
    ) as unknown as CanvasRenderingContext2D;
    drawScene(ctx, scene());
    expect(calls[0]).toBe('fillRect(0,0,640,420)');
    expect(calls).toContain('lineTo(300.456,200)');
    expect(calls.filter((c) => c.startsWith('arc('))).toHaveLength(2);
    expect(calls).toContain('fillText(files.example.test,40,24)');
    // The selected node has its ring.
    expect(calls.filter((c) => c === 'stroke()')).toHaveLength(2);
  });
});

