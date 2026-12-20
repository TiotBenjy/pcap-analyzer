import { describe, expect, it } from 'vitest';
import type { SmbAnnounceInfo } from '../../api/types/SmbAnnounceInfo';
import { filterAnnounces } from './filter';

const announce = (server_name: string, names: string[], comment = ''): SmbAnnounceInfo => ({
  source: { ip: '192.168.1.50', names, category: 'private', country: null },
  kind: 'host',
  server_name,
  dst_name: 'WORKGROUP<1D>',
  os_label: 'Windows 10',
  os_version: '10.0',
  roles: [],
  comment,
  announce_count: 1,
  first_ts_us: 0,
  last_ts_us: 0,
});

describe('SMB search', () => {
  const items = [announce('FILESRV01', ['files.lan'], 'Serveur de la Comptabilité'), announce('PC2', ['pc2.lan'])];

  it('keeps everything without a search', () => {
    expect(filterAnnounces(items, '  ')).toEqual(items);
  });

  it('folds case beyond ASCII and reads names and comments', () => {
    expect(filterAnnounces(items, 'COMPTABILITÉ').map((a) => a.server_name)).toEqual(['FILESRV01']);
    expect(filterAnnounces(items, 'pc2.LAN').map((a) => a.server_name)).toEqual(['PC2']);
    expect(filterAnnounces(items, '192.168.1.5')).toHaveLength(2);
  });
});
