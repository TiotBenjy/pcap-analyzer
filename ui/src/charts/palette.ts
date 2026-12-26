// Single source of truth for chart colors (docs/UI_GUIDELINES.md, "Palette des graphiques").
// A category keeps the same color everywhere in the application.

import type { AddressCategory } from '../api/types/AddressCategory';

/** Categorical palette, fixed order, colorblind-friendly. The last entry is reserved for "Other". */
export const CATEGORICAL = [
  '#2563eb',
  '#0d9488',
  '#d97706',
  '#7c3aed',
  '#db2777',
  '#65a30d',
  '#0891b2',
  '#737373',
] as const;

export const OTHER_COLOR = CATEGORICAL[7];

/**
 * Neutral fill of single-series rankings (bars that are not a category of the palette): the
 * default bar of `BarList`. A ranking of names, ports, vendors or countries has no category, so no
 * hue (docs/UI_GUIDELINES.md, "Couleur des barres").
 */
export const NEUTRAL = '#71717a';

/**
 * Fixed assignments for well-known protocol categories, including every series of the Overview
 * traffic chart (`TrafficProtocol`). Eight hues for thirteen series: a hue is a family, and the
 * protocols most often seen together have their own (HTTP, TLS, DNS, SMB, NetBIOS, DHCP):
 * - blue: HTTP;
 * - teal: encrypted sessions (TLS, QUIC, SSH);
 * - amber: DNS;
 * - violet: SMB;
 * - cyan: NetBIOS (and its name service NBNS);
 * - lime: network configuration and management (DHCP, SNMP, Wi-Fi management frames);
 * - pink: transport without an identified application (other TCP, other UDP, ICMP);
 * - grey: other.
 * The legend and the tooltip name the members of a family.
 */
const FIXED: Readonly<Record<string, string>> = {
  http: CATEGORICAL[0],
  tls: CATEGORICAL[1],
  quic: CATEGORICAL[1],
  ssh: CATEGORICAL[1],
  dns: CATEGORICAL[2],
  // Name services of the DNS view (DNS keeps its hue, NBNS that of NetBIOS).
  llmnr: CATEGORICAL[0],
  mdns: CATEGORICAL[1],
  nbns: CATEGORICAL[6],
  smb: CATEGORICAL[3],
  netbios: CATEGORICAL[6],
  dhcp: CATEGORICAL[5],
  snmp: CATEGORICAL[5],
  wifi_mgmt: CATEGORICAL[5],
  tcp: CATEGORICAL[4],
  other_tcp: CATEGORICAL[4],
  udp: CATEGORICAL[4],
  other_udp: CATEGORICAL[4],
  icmp: CATEGORICAL[4],
  other: OTHER_COLOR,
};

const ASSIGNABLE = CATEGORICAL.slice(0, 7);

/** Deterministic hash so unknown categories also keep a stable color across views and reloads. */
function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function colorFor(category: string): string {
  const key = category.trim().toLowerCase();
  return FIXED[key] ?? ASSIGNABLE[hash(key) % ASSIGNABLE.length] ?? OTHER_COLOR;
}

/**
 * Color of the part at `index` of a chart whose parts have no fixed color (operating systems,
 * values of the capture), in the order of the chart: the palette in its fixed order, never cycled;
 * from the eighth part on, the "Other" grey (such parts belong in "Other").
 */
export function rankColor(index: number): string {
  return ASSIGNABLE[index] ?? OTHER_COLOR;
}

/**
 * Colors of the parts of one chart, so that no two parts share a color (docs/UI_GUIDELINES.md):
 * each part keeps its own color unless an earlier part already has it; such a part takes the first
 * color of the palette that the chart does not use yet (the grey of "Other" included, kept for one
 * part only). Only a chart with more parts than the palette has colors keeps a repeat.
 */
export function distinctColors(colors: readonly string[]): string[] {
  const taken = new Set(colors);
  const used = new Set<string>();
  return colors.map((color) => {
    if (!used.has(color)) {
      used.add(color);
      return color;
    }
    const free = ASSIGNABLE.find((c) => !taken.has(c) && !used.has(c));
    if (free === undefined) return color;
    used.add(free);
    return free;
  });
}

/** HTTP method groups (`method_group` of the API), shared by both HTTP views. */
export const HTTP_METHOD_COLORS: Readonly<Record<string, string>> = {
  GET: CATEGORICAL[0],
  POST: CATEGORICAL[1],
  HEAD: CATEGORICAL[2],
  OPTIONS: CATEGORICAL[3],
  PUT: CATEGORICAL[4],
  PATCH: CATEGORICAL[5],
  // CONNECT is rarely beside DELETE; when both are in a chart, `distinctColors` separates them.
  DELETE: CATEGORICAL[6],
  CONNECT: CATEGORICAL[6],
  other: OTHER_COLOR,
};

/**
 * HTTP status classes. Success is the green of the palette; the five classes stay at least 15
 * apart (OKLab x 100, all pairs, light and dark: palette validator), 1xx and 2xx included.
 */
export const HTTP_STATUS_COLORS: Readonly<Record<string, string>> = {
  '1xx': CATEGORICAL[6],
  '2xx': CATEGORICAL[5],
  '3xx': CATEGORICAL[0],
  '4xx': CATEGORICAL[2],
  '5xx': CATEGORICAL[4],
  other: OTHER_COLOR,
};

/**
 * One color per TLS version (`null`: no ServerHello, grey); TLS 1.3 takes the TLS hue. DTLS 1.3
 * and 1.2 have their own colors, DTLS 1.0 shares the one of the obsolete SSL versions.
 */
export function tlsVersionColor(v: number | null): string {
  switch (v) {
    case 0xfefc:
      return CATEGORICAL[5];
    case 0xfefd:
      return CATEGORICAL[6];
    case 0xfeff:
      return CATEGORICAL[4];
    case 0x0304:
      return CATEGORICAL[1];
    case 0x0303:
      return CATEGORICAL[0];
    case 0x0302:
      return CATEGORICAL[3];
    case 0x0301:
      return CATEGORICAL[2];
    case 0x0300:
    case 0x0002:
      return CATEGORICAL[4];
    default:
      return OTHER_COLOR;
  }
}

/** Sequential single-hue blue scale (5 steps), light to dark, for choropleths and heatmaps. */
export const SEQUENTIAL = ['#dbeafe', '#93c5fd', '#3b82f6', '#1d4ed8', '#1e3a8a'] as const;

/** Same blue scale for the dark theme: dark to bright, so that low values do not glare. */
export const SEQUENTIAL_DARK = ['#172554', '#1e3a8a', '#1d4ed8', '#3b82f6', '#93c5fd'] as const;

/**
 * Choropleth read by its colors with a legend (countries of Connections): the four strongest
 * blues, so that the first step stands out from the countries without data (`NO_DATA`), at about
 * 2.2:1 in both themes, and from the background.
 */
export const CHOROPLETH = ['#60a5fa', '#3b82f6', '#1d4ed8', '#1e3a8a'] as const;
export const CHOROPLETH_DARK = ['#1d4ed8', '#3b82f6', '#60a5fa', '#93c5fd'] as const;

/** Countries without data on such a choropleth: neutral gray, outlined, never a blue step. */
export const NO_DATA = { fill: '#f4f4f5', border: '#a1a1aa' } as const;
export const NO_DATA_DARK = { fill: '#27272a', border: '#52525b' } as const;

/**
 * Address categories (`AddressCategory`, backend labels) for network legends: the color is defined
 * once (nodes are discs, docs/specs/network.md). Labels come from the dictionaries (`addressCategories.<label>`; `private` is
 * shown as "LAN"). CGNAT shares a hue with nothing else; unspecified and reserved addresses
 * (documentation ranges...) use the "Other" grey.
 */
export const ADDRESS_CATEGORIES: Readonly<Record<AddressCategory, { color: string }>> = {
  private: { color: CATEGORICAL[0] },
  public: { color: CATEGORICAL[2] },
  broadcast: { color: CATEGORICAL[4] },
  multicast: { color: CATEGORICAL[1] },
  link_local: { color: CATEGORICAL[6] },
  loopback: { color: CATEGORICAL[5] },
  cgnat: { color: CATEGORICAL[3] },
  unspecified: { color: OTHER_COLOR },
  reserved: { color: OTHER_COLOR },
};

/** Legend order of the address categories. */
export const ADDRESS_CATEGORY_ORDER: readonly AddressCategory[] = [
  'private',
  'public',
  'broadcast',
  'multicast',
  'link_local',
  'loopback',
  'cgnat',
  'unspecified',
  'reserved',
];

/** Address categories with a color of their own, in legend order; the others share the grey. */
export const LEGEND_CATEGORIES: readonly AddressCategory[] = ADDRESS_CATEGORY_ORDER.filter(
  (c) => ADDRESS_CATEGORIES[c].color !== OTHER_COLOR,
);
