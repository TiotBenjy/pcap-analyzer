import type { ViewStrings } from './types';
import * as VIEWS from '../views/registry';

// Strings of every view (`views/*/*.i18n.ts`), collected from the registry (src/views/registry.ts)
// into the shape of the dictionaries: en.ts and fr.ts spread them, so that a new view edits
// neither of them. Two declarations of the same key (a view named like a key of the dictionaries,
// a credential kind declared by two protocols) throw when the dictionaries are built, instead of one
// silently replacing the other.

type Registry = typeof VIEWS;
/** Id of a view of the registry (`dns`, `httpHeaders`...). */
export type ViewId = keyof Registry;
type En<K extends ViewId> = Registry[K]['texts']['en'];
type WithView = { [K in ViewId]: En<K> extends { view: object } ? K : never }[ViewId];
type WithModule = { [K in ViewId]: En<K> extends { module: string } ? K : never }[ViewId];

export interface CollectedTexts {
  /** `nav.items.<id>`: every view. */
  readonly nav: Readonly<Record<ViewId, string>>;
  /** `nav.modules.<id>`: views shown as Overview module cards. */
  readonly modules: Readonly<Record<WithModule, string>>;
  /** `views.<id>`: views with strings of their own. */
  readonly views: { readonly [K in WithView]: En<K> extends { view: infer V } ? V : never };
}

/** Registry entries as `collectTexts` reads them (the registry itself, or a test's). */
export type TextsRegistry = Readonly<Record<string, { readonly texts: { readonly en: ViewStrings; readonly fr: ViewStrings } }>>;

/** Adds `entries` to `into` under `where`, throwing on a key `into` already has. */
function claim(where: string, into: Record<string, unknown>, entries: object, by: string): void {
  for (const [key, value] of Object.entries(entries)) {
    if (Object.hasOwn(into, key)) throw new Error(`i18n: ${where}.${key} is declared twice, the second time by ${by}`);
    into[key] = value;
  }
}

/**
 * `{ ...collected, ...own }`: the strings collected from the views, then the dictionary's own keys
 * under `where` (`nav.items`, `views`). Throws when a view is named like one of the own keys.
 * `const O` keeps the literal types of en.ts (`as const` does not reach a call's arguments).
 */
export function withOwnKeys<C extends object, const O extends object>(where: string, collected: C, own: O): C & O {
  const out: Record<string, unknown> = {};
  claim(where, out, collected, 'a view');
  claim(where, out, own, 'the dictionary');
  return out as C & O;
}

/** The strings of every view in `lang`, keyed as in the dictionaries. */
export function collectTexts(lang: 'en' | 'fr', registry: TextsRegistry = VIEWS): CollectedTexts {
  const nav: Record<string, string> = {};
  const modules: Record<string, string> = {};
  const views: Record<string, object> = {};
  const contributions: [string, NonNullable<ViewStrings['credentials']>][] = [];
  for (const [id, entry] of Object.entries(registry)) {
    const strings = entry.texts[lang];
    nav[id] = strings.nav;
    if (strings.module !== undefined) modules[id] = strings.module;
    if (strings.view !== undefined) views[id] = strings.view;
    if (strings.credentials !== undefined) contributions.push([id, strings.credentials]);
  }
  // Credentials only aggregates: each protocol names the kinds and detail keys it emits, next to
  // those of the Credentials view itself; none may name a key another one already names.
  const credentials = views.credentials as { kind?: object; detailKey?: object } | undefined;
  const kind: Record<string, unknown> = { ...credentials?.kind };
  const detailKey: Record<string, unknown> = { ...credentials?.detailKey };
  for (const [id, declared] of contributions) {
    claim('views.credentials.kind', kind, declared.kind ?? {}, `view ${id}`);
    claim('views.credentials.detailKey', detailKey, declared.detailKey ?? {}, `view ${id}`);
  }
  if (credentials !== undefined) views.credentials = { ...credentials, kind, detailKey };
  return { nav, modules, views } as unknown as CollectedTexts;
}
