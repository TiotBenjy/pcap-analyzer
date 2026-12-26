/** The character CSS draws for `text-overflow: ellipsis`. */
const ELLIPSIS = '\u2026';

/**
 * Blank left between the ellipsis of a cut `head` and its right edge: the browser draws the
 * ellipsis after the last whole character that fits, so up to one character of room stays
 * unused (CSS start-aligns an overflowing line, whatever `text-align`). 0 when the head is not
 * cut, or without layout (tests).
 */
export function ellipsisGap(head: HTMLElement): number {
  if (head.scrollWidth <= head.clientWidth) return 0;
  const box = head.getBoundingClientRect();
  if (box.width === 0) return 0;
  const probe = document.createElement('span');
  probe.textContent = ELLIPSIS;
  head.append(probe);
  const ellipsis = probe.getBoundingClientRect().width;
  probe.remove();
  const limit = box.left + head.clientWidth - ellipsis;
  // Characters of the head in order (left to right: the text is isolated as such when needed).
  const chars: [Text, number][] = [];
  const walker = document.createTreeWalker(head, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
    const text = node as Text;
    for (let i = 0; i < text.length; i++) chars.push([text, i]);
  }
  const range = document.createRange();
  const right = (index: number) => {
    const [node, offset] = chars[index] as [Text, number];
    range.setStart(node, offset);
    range.setEnd(node, offset + 1);
    return range.getBoundingClientRect().right;
  };
  // Last character whose right edge fits before the ellipsis (binary search: edges grow).
  let lo = -1;
  let hi = chars.length - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi + 1) / 2);
    if (right(mid) <= limit + 0.5) lo = mid;
    else hi = mid - 1;
  }
  const end = lo < 0 ? box.left : right(lo);
  return Math.max(0, Math.floor(limit - end));
}
