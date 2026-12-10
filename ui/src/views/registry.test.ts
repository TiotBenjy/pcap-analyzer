import { describe, expect, it } from 'vitest';
import { NAV_ITEMS, navItems } from '../app/nav';
import type { ViewManifest } from '../app/views';
import { en } from '../i18n/en';
import { fr } from '../i18n/fr';
import { type CollectedTexts, collectTexts, type TextsRegistry, withOwnKeys } from '../i18n/views';
import type { ViewStrings } from '../i18n/types';
import * as VIEWS from './registry';

// Every view manifest (`<folder>/<id>.view.ts`) on disk, to check the registry against.
const MANIFESTS = import.meta.glob('./**/*.view.ts', { eager: true });

const manifest = (path: `/${string}`, order: number): { view: ViewManifest } => ({
  view: { scope: 'session', path, icon: VIEWS.dns.view.icon, group: 'analysis', order, enabled: true },
});
const texts = (strings: ViewStrings): TextsRegistry[string] => ({ texts: { en: strings, fr: strings } });

const REGISTRY: TextsRegistry = VIEWS;
const DICTIONARIES = [
  ['en', en],
  ['fr', fr],
] as const;

/** Keys of `dict` that no view contributed (`collected`): the dictionary's own (`session`, `settings`...). */
const ownKeys = (dict: object, collected: object): string[] => Object.keys(dict).filter((k) => !Object.hasOwn(collected, k));

/**
 * View ids that are also a key the dictionary declares itself under `nav.items` or `views`. The
 * assembly only throws when the view has strings at that place: a view without `view` strings named
 * `import` would pass it, then silently share `views.import` with the import dialog.
 */
function namedLikeOwnKeys(
  ids: readonly string[],
  dict: { readonly nav: { readonly items: object }; readonly views: object },
  collected: CollectedTexts,
): string[] {
  const own = new Set([...ownKeys(dict.nav.items, collected.nav), ...ownKeys(dict.views, collected.views)]);
  return ids.filter((id) => own.has(id));
}

/** `[view id, key]` of every credential kind (or detail key) a view declares in `lang`. */
const declared = (lang: 'en' | 'fr', field: 'kind' | 'detailKey'): [string, string][] =>
  Object.entries(REGISTRY).flatMap(([id, entry]) =>
    Object.keys(entry.texts[lang].credentials?.[field] ?? {}).map((key): [string, string] => [id, key]),
  );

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

// The same collisions against the real registry and dictionaries: each test passes on the current
// code and shows, with a view added to the real registry, that a collision would fail it.
describe('view registry against the dictionaries', () => {
  const ids = Object.keys(REGISTRY);

  it.each(DICTIONARIES)('%s: no view is named like a key the dictionary declares outside the views', (lang, dict) => {
    const collected = collectTexts(lang);
    expect(namedLikeOwnKeys(ids, dict, collected)).toEqual([]);
    // Fabricated: a view named like the dictionary's own `views.session` or `nav.items.settings`,
    // even without strings of its own (which the assembly alone would not see).
    expect(namedLikeOwnKeys([...ids, 'session', 'settings'], dict, collected)).toEqual(['session', 'settings']);
  });

  it.each(DICTIONARIES)('%s: a view named like an own key of `views` fails the assembly', (lang, dict) => {
    const collected = collectTexts(lang);
    const own = ownKeys(dict.views, collected.views);
    expect(own).toContain('session');
    for (const key of own) {
      const ownPart = Object.fromEntries(own.map((k) => [k, (dict.views as Record<string, unknown>)[k]]));
      const fabricated = collectTexts(lang, { ...REGISTRY, [key]: texts({ nav: 'Label', view: { title: 'Title' } }) });
      expect(() => withOwnKeys('views', fabricated.views, ownPart)).toThrow(
        `i18n: views.${key} is declared twice, the second time by the dictionary`,
      );
    }
  });

  it.each(['en', 'fr'] as const)('%s: every credential kind and detail key is declared by one protocol', (lang) => {
    expect(() => collectTexts(lang)).not.toThrow();
    const kinds = declared(lang, 'kind');
    const detailKeys = declared(lang, 'detailKey');
    expect(kinds.length).toBeGreaterThan(0);
    expect(detailKeys.length).toBeGreaterThan(0);
    // Fabricated: a second protocol declaring a kind or a detail key another one already declares.
    for (const [, key] of kinds) {
      const twin = texts({ nav: 'Twin', credentials: { kind: { [key]: 'Twin' } } });
      expect(() => collectTexts(lang, { ...REGISTRY, zzTwin: twin })).toThrow(
        `i18n: views.credentials.kind.${key} is declared twice, the second time by view zzTwin`,
      );
    }
    for (const [, key] of detailKeys) {
      const twin = texts({ nav: 'Twin', credentials: { detailKey: { [key]: 'Twin' } } });
      expect(() => collectTexts(lang, { ...REGISTRY, zzTwin: twin })).toThrow(
        `i18n: views.credentials.detailKey.${key} is declared twice, the second time by view zzTwin`,
      );
    }
  });

  it('declares the same credential kinds and detail keys in English and French', () => {
    expect(declared('fr', 'kind')).toEqual(declared('en', 'kind'));
    expect(declared('fr', 'detailKey')).toEqual(declared('en', 'detailKey'));
  });
});
