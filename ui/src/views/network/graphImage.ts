import { visibleText } from '../../lib/visibleText';

// Image of the Network graph as shown (ADR-068): the scene drawn by sigma (edges, nodes, the
// labels its label drawer placed), read back from the renderer in viewport pixels, written by the
// application itself as SVG or drawn on a 2D canvas for PNG. Nothing of the capture is rendered as
// markup: labels are text, made visible (ADR-048) then escaped. The SVG holds only the elements and
// attributes the API accepts (`crates/netsift-api/src/graph_images.rs`).

export interface SceneEdge {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  color: string;
  width: number;
}

export interface SceneNode {
  x: number;
  y: number;
  r: number;
  color: string;
  /** Selected node: drawn with a ring. */
  highlighted: boolean;
}

export interface SceneLabel {
  /** Left end of the baseline. */
  x: number;
  y: number;
  text: string;
}

export interface GraphScene {
  width: number;
  height: number;
  background: string;
  /** Ring of the highlighted node. */
  ring: string;
  label: { color: string; halo: string; font: string; size: number; weight: string };
  edges: SceneEdge[];
  /** In drawing order (later on top). */
  nodes: SceneNode[];
  labels: SceneLabel[];
  /** Accessible name of the SVG (`aria-label`, `title`). */
  title: string;
}

/** Device pixels per CSS pixel of the PNG (sharp on high-density screens and in print). */
export const PNG_SCALE = 2;

/** Numbers of the SVG: two decimals at most, no exponent. */
function n(value: number): string {
  if (!Number.isFinite(value)) return '0';
  return String(Math.round(value * 100) / 100);
}

/** Text or attribute value escaped for XML 1.0 (characters it forbids are dropped). */
export function xmlEscape(text: string): string {
  return (
    text
      // Controls are already made visible by `visibleText`; lone surrogates and U+FFFE/U+FFFF
      // remain, which XML 1.0 forbids.
      // eslint-disable-next-line no-control-regex
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&apos;')
  );
}

/** Color of the scene as written in the file: only `#rgb`, `#rrggbb` or `#rrggbbaa`, else a grey. */
function color(value: string): string {
  return /^#[0-9a-f]{3,8}$/i.test(value) ? value : '#737373';
}

/** The scene as an SVG document (UTF-8 text). */
export function sceneToSvg(scene: GraphScene): string {
  const { width, height } = scene;
  const out: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${n(width)}" height="${n(height)}" viewBox="0 0 ${n(width)} ${n(height)}" role="img" aria-label="${xmlEscape(scene.title)}">`,
    `<title>${xmlEscape(scene.title)}</title>`,
    `<rect x="0" y="0" width="${n(width)}" height="${n(height)}" fill="${color(scene.background)}"/>`,
    '<g stroke-linecap="round">',
  ];
  for (const e of scene.edges) {
    out.push(
      `<line x1="${n(e.x1)}" y1="${n(e.y1)}" x2="${n(e.x2)}" y2="${n(e.y2)}" stroke="${color(e.color)}" stroke-width="${n(e.width)}"/>`,
    );
  }
  out.push('</g>', '<g>');
  for (const node of scene.nodes) {
    const ring = node.highlighted ? ` stroke="${color(scene.ring)}" stroke-width="2"` : '';
    out.push(`<circle cx="${n(node.x)}" cy="${n(node.y)}" r="${n(node.r)}" fill="${color(node.color)}"${ring}/>`);
  }
  out.push('</g>');
  const l = scene.label;
  out.push(
    `<g font-family="${xmlEscape(l.font)}" font-size="${n(l.size)}" font-weight="${xmlEscape(l.weight)}" fill="${color(l.color)}" stroke="${color(l.halo)}" stroke-width="3" stroke-linejoin="round" paint-order="stroke">`,
  );
  for (const label of scene.labels) {
    out.push(`<text x="${n(label.x)}" y="${n(label.y)}">${xmlEscape(visibleText(label.text))}</text>`);
  }
  out.push('</g>', '</svg>');
  return out.join('\n');
}

/** Draws the scene on a 2D context whose unit is one CSS pixel of the scene. */
export function drawScene(ctx: CanvasRenderingContext2D, scene: GraphScene): void {
  ctx.fillStyle = scene.background;
  ctx.fillRect(0, 0, scene.width, scene.height);
  ctx.lineCap = 'round';
  for (const e of scene.edges) {
    ctx.strokeStyle = e.color;
    ctx.lineWidth = e.width;
    ctx.beginPath();
    ctx.moveTo(e.x1, e.y1);
    ctx.lineTo(e.x2, e.y2);
    ctx.stroke();
  }
  for (const node of scene.nodes) {
    ctx.fillStyle = node.color;
    ctx.beginPath();
    ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2);
    ctx.fill();
    if (node.highlighted) {
      ctx.strokeStyle = scene.ring;
      ctx.lineWidth = 2;
      ctx.stroke();
    }
  }
  const l = scene.label;
  ctx.font = `${l.weight} ${String(l.size)}px ${l.font}`;
  ctx.lineJoin = 'round';
  ctx.lineWidth = 3;
  for (const label of scene.labels) {
    const text = visibleText(label.text);
    ctx.strokeStyle = l.halo;
    ctx.strokeText(text, label.x, label.y);
    ctx.fillStyle = l.color;
    ctx.fillText(text, label.x, label.y);
  }
}

/** The scene as a PNG, drawn at `PNG_SCALE` device pixels per CSS pixel. */
export function sceneToPng(scene: GraphScene, doc: Document = document): Promise<Blob> {
  const canvas = doc.createElement('canvas');
  canvas.width = Math.max(1, Math.round(scene.width * PNG_SCALE));
  canvas.height = Math.max(1, Math.round(scene.height * PNG_SCALE));
  const ctx = canvas.getContext('2d');
  if (ctx === null) return Promise.reject(new Error('no 2D canvas'));
  ctx.scale(PNG_SCALE, PNG_SCALE);
  drawScene(ctx, scene);
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob === null) reject(new Error('PNG encoding failed'));
      else resolve(blob);
    }, 'image/png');
  });
}
