import { describe, expect, it } from 'vitest';
import {
  ADDRESS_CATEGORIES,
  ADDRESS_CATEGORY_ORDER,
  CATEGORICAL,
  colorFor,
  distinctColors,
  HTTP_METHOD_COLORS,
  HTTP_STATUS_COLORS,
  OTHER_COLOR,
  rankColor,
  SERVER_ROLE,
  tlsVersionColor,
} from './palette';

describe('palette', () => {
  it('has the 8 documented colors, last one for Other', () => {
    expect(CATEGORICAL).toHaveLength(8);
    expect(OTHER_COLOR).toBe('#737373');
  });
  it('gives fixed protocols a fixed color, case-insensitively', () => {
    expect(colorFor('HTTP')).toBe(colorFor('http'));
    expect(colorFor('other')).toBe(OTHER_COLOR);
  });
  it('gives every traffic series of the Overview a fixed color, Other only to "other"', () => {
    const series = ['dns', 'http', 'tls', 'smb', 'netbios', 'ssh', 'quic', 'dhcp', 'snmp', 'wifi_mgmt', 'other_tcp', 'other_udp'];
    for (const s of series) expect(CATEGORICAL.slice(0, 7)).toContain(colorFor(s));
    expect(colorFor('other_tcp')).toBe(colorFor('tcp'));
    expect(colorFor('other_udp')).toBe(colorFor('udp'));
    expect(new Set(['dns', 'http', 'tls', 'netbios'].map(colorFor)).size).toBe(4);
  });
  it('separates the protocols most often seen together', () => {
    // SMB and NetBIOS, DNS and DHCP: each its own hue (review of P6.13).
    const common = ['http', 'tls', 'dns', 'smb', 'netbios', 'dhcp'];
    expect(new Set(common.map(colorFor)).size).toBe(common.length);
    expect(colorFor('smb')).not.toBe(colorFor('netbios'));
    expect(colorFor('dns')).not.toBe(colorFor('dhcp'));
    // A hue is a family: the NetBIOS name service keeps that of NetBIOS, QUIC and SSH that of TLS.
    expect(colorFor('nbns')).toBe(colorFor('netbios'));
    expect(colorFor('quic')).toBe(colorFor('tls'));
    expect(colorFor('ssh')).toBe(colorFor('tls'));
    expect(colorFor('snmp')).toBe(colorFor('dhcp'));
  });
  it('colors the parts of a chart without fixed colors in palette order, never cycled', () => {
    expect([0, 1, 2].map(rankColor)).toEqual(CATEGORICAL.slice(0, 3));
    expect(rankColor(6)).toBe(CATEGORICAL[6]);
    // An eighth part is grey: it belongs in "Other", it never takes the first hue again.
    expect(rankColor(7)).toBe(OTHER_COLOR);
    expect(rankColor(12)).toBe(OTHER_COLOR);
  });
  it('is deterministic and never assigns Other to unknown categories', () => {
    for (const c of ['ldap', 'kerberos', 'ntp', 'ssdp', 'sip']) {
      expect(colorFor(c)).toBe(colorFor(c));
      expect(colorFor(c)).not.toBe(OTHER_COLOR);
      expect(CATEGORICAL).toContain(colorFor(c));
    }
  });
  it('gives every address category a color and a shape, distinct for the legend categories', () => {
    expect(Object.keys(ADDRESS_CATEGORIES).sort()).toEqual([...ADDRESS_CATEGORY_ORDER].sort());
    const legend = ['private', 'public', 'broadcast', 'multicast', 'link_local', 'loopback'] as const;
    expect(new Set(legend.map((c) => ADDRESS_CATEGORIES[c].color)).size).toBe(legend.length);
    for (const c of legend) expect(ADDRESS_CATEGORIES[c].color).not.toBe(OTHER_COLOR);
    // The server role is a shape only.
    expect(Object.values(ADDRESS_CATEGORIES).map((c) => c.shape)).not.toContain(SERVER_ROLE.shape);
  });
});

describe('distinctColors', () => {
  it('keeps the colors of a chart whose parts all differ', () => {
    expect(distinctColors([CATEGORICAL[0], CATEGORICAL[2], OTHER_COLOR])).toEqual([CATEGORICAL[0], CATEGORICAL[2], OTHER_COLOR]);
  });

  it('gives a repeated color the first one the chart does not use', () => {
    // DELETE and CONNECT share a hue; GET and POST take the first two.
    const colors = distinctColors([CATEGORICAL[0], CATEGORICAL[6], CATEGORICAL[1], CATEGORICAL[6]]);
    expect(colors).toEqual([CATEGORICAL[0], CATEGORICAL[6], CATEGORICAL[1], CATEGORICAL[2]]);
    expect(new Set(colors).size).toBe(4);
  });

  it('keeps a repeat only when the palette is used up', () => {
    const all = [...CATEGORICAL.slice(0, 7), CATEGORICAL[0]];
    expect(distinctColors(all)).toEqual(all);
  });
});

describe('HTTP and TLS colors', () => {
  it('keeps the status classes apart and success green', () => {
    const classes = ['1xx', '2xx', '3xx', '4xx', '5xx'].map((c) => HTTP_STATUS_COLORS[c]);
    expect(new Set(classes).size).toBe(5);
    expect(HTTP_STATUS_COLORS['2xx']).toBe(CATEGORICAL[5]);
    expect(classes).not.toContain(OTHER_COLOR);
  });

  it('gives each TLS version its own color, TLS 1.3 the TLS hue', () => {
    const versions = [0x0304, 0x0303, 0x0302, 0x0301, 0x0300].map(tlsVersionColor);
    expect(new Set(versions).size).toBe(5);
    expect(tlsVersionColor(0x0304)).toBe(colorFor('tls'));
    expect(tlsVersionColor(null)).toBe(OTHER_COLOR);
    expect(HTTP_METHOD_COLORS['GET']).toBe(colorFor('http'));
  });
});
