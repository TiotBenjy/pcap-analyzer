// Display helpers of the Wi-Fi view.

/**
 * True for a code point that must not be rendered as is: C0/C1 control characters, and the bidi
 * controls and zero-width / invisible marks an attacker could put in an SSID to reorder or hide
 * the surrounding layout. (P6.1 will generalize this neutralization across the UI.)
 */
function unsafe(code: number): boolean {
  return (
    code <= 0x1f ||
    (code >= 0x7f && code <= 0x9f) ||
    (code >= 0x200b && code <= 0x200f) || // zero-width and LTR/RTL marks
    (code >= 0x202a && code <= 0x202e) || // bidi embeddings and overrides
    (code >= 0x2060 && code <= 0x206f) || // word joiner, invisible operators, bidi isolates
    code === 0xfeff || // zero-width no-break space
    (code >= 0xfff9 && code <= 0xfffb) // interlinear annotation controls
  );
}

/**
 * SSID text safe to render: bidi controls and invisible characters become a visible replacement
 * (U+FFFD), so a crafted SSID cannot reorder or hide the surrounding layout.
 */
export function safeSsid(ssid: string): string {
  let out = '';
  for (const ch of ssid) {
    const code = ch.codePointAt(0) ?? 0;
    out += unsafe(code) ? '�' : ch;
  }
  return out;
}
