import { describe, expect, it } from 'vitest';
import { NAV_ITEMS, navItems } from '../app/nav';
import type { ViewManifest } from '../app/views';
import { collectTexts, type TextsRegistry, withOwnKeys } from '../i18n/views';
import type { ViewStrings } from '../i18n/types';
import * as VIEWS from './registry';

// Every view manifest (`<folder>/<id>.view.ts`) on disk, to check the registry against.
const MANIFESTS = import.meta.glob('./**/*.view.ts', { eager: true });

const manifest = (path: `/${string}`, order: number): { view: ViewManifest } => ({
  view: { scope: 'session', path, icon: VIEWS.dns.view.icon, group: 'analysis', order, enabled: true },
});
const texts = (strings: ViewStrings): TextsRegistry[string] => ({ texts: { en: strings, fr: strings } });

describe('view registry', () => {
  it('registers every view manifest under the id of its file', () => {
    const files = Object.entries(MANIFESTS).map(([path, mod]) => [path.replace(/^.*\/([^/]+)\.view\.ts$/, '$1'), mod] as const);
    const ids = files.map(([id]) => id);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i), 'manifests sharing an id').toEqual([]);
    expect([...ids].sort()).toEqual(Object.keys(VIEWS).sort());
    for (const [id, mod] of files) expect(VIEWS[id as keyof typeof VIEWS], id).toBe(mod);
  });

  it('gives every view its own path and order', () => {
    const paths = NAV_ITEMS.map((i) => `${i.scope} ${i.path}`);
    expect(new Set(paths).size).toBe(paths.length);
    const orders = NAV_ITEMS.map((i) => i.order);
    expect(new Set(orders).size).toBe(orders.length);
  });

  it('gives every enabled session view its own module', () => {
    const missing = NAV_ITEMS.filter((i) => i.scope === 'session' && i.enabled && i.load === undefined).map((i) => i.id);
    expect(missing).toEqual([]);
  });

  it('orders the sidebar by `order`', () => {
    const orders = NAV_ITEMS.map((i) => i.order);
    expect(orders).toEqual([...orders].sort((a, b) => a - b));
  });
});

describe('view registry collisions', () => {
  it('rejects two views with the same order', () => {
    expect(() => navItems({ dns: manifest('/dns', 40), tls: manifest('/tls', 40) })).toThrow(
      'views: dns and tls have the same order (40)',
    );
  });

  it('rejects two views with the same path, Settings included', () => {
    expect(() => navItems({ dns: manifest('/dns', 40), tls: manifest('/dns', 50) })).toThrow(
      'views: dns and tls have the same path (session /dns)',
    );
    const settings = { view: { ...manifest('/settings', 50).view, scope: 'global' as const } };
    expect(() => navItems({ prefs: settings })).toThrow('views: prefs and settings have the same path (global /settings)');
  });

  it('rejects a view named like a key of the dictionaries', () => {
    const named = (id: string) => collectTexts('en', { [id]: texts({ nav: 'Label', view: { title: 'Title' } }) });
    expect(() => withOwnKeys('nav.items', named('settings').nav, { settings: 'Settings' })).toThrow(
      'i18n: nav.items.settings is declared twice, the second time by the dictionary',
    );
    expect(() => withOwnKeys('views', named('session').views, { session: {} })).toThrow(
      'i18n: views.session is declared twice, the second time by the dictionary',
    );
    expect(withOwnKeys('views', named('dns').views, { session: {} })).toEqual({ dns: { title: 'Title' }, session: {} });
  });

  it('rejects a credential kind or detail key declared by two protocols', () => {
    const kind = (k: string) => texts({ nav: 'Label', credentials: { kind: { [k]: 'Kind' } } });
    expect(() => collectTexts('en', { sip: kind('digest'), telnet: kind('digest') })).toThrow(
      'i18n: views.credentials.kind.digest is declared twice, the second time by view telnet',
    );
    const detail = (k: string) => texts({ nav: 'Label', credentials: { detailKey: { [k]: 'Key' } } });
    expect(() => collectTexts('fr', { mqtt: detail('uri'), sip: detail('uri') })).toThrow(
      'i18n: views.credentials.detailKey.uri is declared twice, the second time by view sip',
    );
  });

  it('rejects a credential kind the Credentials view already names', () => {
    const credentials = texts({ nav: 'Credentials', view: { kind: { ftp: 'USER / PASS' }, detailKey: {} } });
    const ftp = texts({ nav: 'FTP', credentials: { kind: { ftp: 'Login' } } });
    expect(() => collectTexts('en', { credentials, ftp })).toThrow(
      'i18n: views.credentials.kind.ftp is declared twice, the second time by view ftp',
    );
    const sip = texts({ nav: 'SIP', credentials: { kind: { 'sip-digest': 'SIP Digest' } } });
    expect(collectTexts('en', { credentials, sip }).views).toEqual({
      credentials: { kind: { ftp: 'USER / PASS', 'sip-digest': 'SIP Digest' }, detailKey: {} },
    });
  });
});
