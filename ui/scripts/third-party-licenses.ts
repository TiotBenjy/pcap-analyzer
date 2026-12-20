// Third-party licenses of the shipped application: the Rust crates of the desktop binary
// (cargo-about JSON, about.toml), the npm packages of the UI bundle (production entries of
// ui/package-lock.json, texts read from ui/node_modules) and the fonts embedded in the binary
// (`EMBEDDED_FONTS`, PDF reports), plus the code that development packages copy into the bundle
// (`BUNDLED_DEV_CODE`). Crates that only run at build time (procedural macros and what only they use,
// absent from `--shipped`) are named apart, without texts. Writes, or checks with `--check`:
//   - ui/src/views/settings/licenses/third-party-licenses.json  (Settings > About, lazy-loaded)
//   - THIRD_PARTY_LICENSES (repository root, cited by NOTICE, shipped in every bundle)
// Run by scripts/ct/licenses.sh (`./x.sh licenses [--check]`), never by the application: no
// network access, deterministic output (no date, no version, no absolute path).
//
//   node --experimental-strip-types ui/scripts/third-party-licenses.ts --cargo <about.json> \
//     --shipped <crates.txt> [--check]
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export type Source = 'cargo' | 'npm' | 'font';

export interface LicenseText {
  /** License name (crates) or file name inside the package (npm). */
  title: string;
  text: string;
}

export interface ThirdPartyPackage {
  name: string;
  version: string;
  source: Source;
  /** License expression declared by the package, whitespace normalized. */
  declared: string;
  /** License(s) whose terms are reproduced, joined with " AND ": the grouping key in the UI. */
  license: string;
  /** Indexes into `texts`: license texts first, then NOTICE files. */
  texts: number[];
  /** No license file in the package: the reference text of the license is reproduced. */
  reference?: true;
  /** Only this part of the package is included (code a development package copies into the bundle). */
  part?: string;
}

export interface ThirdPartyLicenses {
  packages: ThirdPartyPackage[];
  texts: LicenseText[];
}

/** Licenses accepted for npm packages on top of about.toml (fonts, public-domain dedications). */
export const NPM_EXTRA_LICENSES = ['0BSD', 'Unlicense', 'OFL-1.1'];

/**
 * Fonts embedded in the Rust binary (`include_bytes!`), unmodified, with the license file shipped
 * next to them in the repository: IBM Plex for the PDF reports (ADR-046). The version is the one of
 * the upstream release the files come from (crates/netsift-report/fonts/README.md).
 */
export const EMBEDDED_FONTS: readonly { name: string; version: string; license: string; file: string }[] = [
  { name: 'IBM Plex Mono', version: '2.5.0', license: 'OFL-1.1', file: 'crates/netsift-report/fonts/OFL.txt' },
  { name: 'IBM Plex Sans', version: '1.3.6', license: 'OFL-1.1', file: 'crates/netsift-report/fonts/OFL.txt' },
];

/**
 * Code of development packages (absent from the production entries of package-lock.json) that the
 * build copies into the UI bundle, with the part concerned. `until`: the license file goes on with
 * the licenses of the package's own bundled dependencies, not shipped by us; cut there.
 */
export const BUNDLED_DEV_CODE: readonly { name: string; part: string; file: string; until?: string }[] = [
  { name: 'tailwindcss', part: 'preflight.css (base styles)', file: 'LICENSE' },
  {
    name: 'vite',
    part: 'modulepreload polyfill and preload helper',
    file: 'LICENSE.md',
    until: '# Licenses of bundled dependencies',
  },
];

/** Upstream of the embedded fonts. */
const FONT_SOURCE = 'https://github.com/IBM/plex';

// --- SPDX expressions -------------------------------------------------------------------

/**
 * Alternatives of an SPDX expression in disjunctive normal form: each alternative is the list of
 * licenses that apply together. `WITH` exceptions stay attached to their license.
 */
export function alternatives(expression: string): string[][] {
  const tokens = expression
    .replace(/\(/g, ' ( ')
    .replace(/\)/g, ' ) ')
    .split(/\s+/)
    .filter((t) => t !== '');
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => {
    const t = tokens[pos];
    if (t === undefined) throw new Error(`unexpected end of license expression: ${expression}`);
    pos += 1;
    return t;
  };
  const parseOr = (): string[][] => {
    let result = parseAnd();
    while (peek()?.toUpperCase() === 'OR') {
      next();
      result = [...result, ...parseAnd()];
    }
    return result;
  };
  const parseAnd = (): string[][] => {
    let result = parseAtom();
    while (peek()?.toUpperCase() === 'AND') {
      next();
      const right = parseAtom();
      result = result.flatMap((l) => right.map((r) => [...l, ...r]));
    }
    return result;
  };
  const parseAtom = (): string[][] => {
    const t = next();
    if (t === '(') {
      const inner = parseOr();
      if (next() !== ')') throw new Error(`unbalanced parentheses in license expression: ${expression}`);
      return inner;
    }
    if (t === ')' || /^(AND|OR|WITH)$/i.test(t)) throw new Error(`invalid license expression: ${expression}`);
    if (peek()?.toUpperCase() === 'WITH') {
      next();
      return [[`${t} WITH ${next()}`]];
    }
    return [[t]];
  };
  const result = parseOr();
  if (pos !== tokens.length) throw new Error(`invalid license expression: ${expression}`);
  return result;
}

/**
 * Licenses to comply with for `expression`: the alternative made only of accepted licenses whose
 * least preferred license comes first in `accepted`, or `null` if none is acceptable.
 */
export function chooseLicenses(expression: string, accepted: readonly string[]): string[] | null {
  let best: { rank: number; licenses: string[] } | null = null;
  for (const alt of alternatives(expression)) {
    const ranks = alt.map((l) => accepted.indexOf(l));
    if (ranks.some((r) => r < 0)) continue;
    const rank = Math.max(...ranks);
    if (best === null || rank < best.rank) {
      best = { rank, licenses: [...new Set(alt)].sort((a, b) => accepted.indexOf(a) - accepted.indexOf(b)) };
    }
  }
  return best?.licenses ?? null;
}

/**
 * String array `key = [...]` of a TOML file, at the top level or in `[section]` (string literals
 * only, comments ignored): enough for the license lists of about.toml and deny.toml.
 */
export function tomlStringArray(toml: string, key: string, section?: string): string[] {
  let text = toml.replace(/#.*$/gm, '');
  if (section !== undefined) {
    const header = text.split('\n').findIndex((l) => l.trim() === `[${section}]`);
    if (header < 0) throw new Error(`no [${section}] section`);
    const lines = text.split('\n').slice(header + 1);
    const end = lines.findIndex((l) => l.startsWith('['));
    text = (end < 0 ? lines : lines.slice(0, end)).join('\n');
  } else {
    const firstSection = text.search(/^\[/m);
    if (firstSection >= 0) text = text.slice(0, firstSection);
  }
  const block = new RegExp(`^${key}\\s*=\\s*\\[([\\s\\S]*?)\\]`, 'm').exec(text)?.[1];
  if (block === undefined) throw new Error(`no ${key} = [...]${section === undefined ? '' : ` in [${section}]`}`);
  return [...block.matchAll(/"([^"]+)"/g)].map((m) => m[1] ?? '');
}

/** `accepted = [...]` of about.toml, in order of preference. */
export const acceptedFromAboutToml = (toml: string): string[] => tomlStringArray(toml, 'accepted');

// --- Inputs -------------------------------------------------------------------------------

/** Line endings, trailing spaces and surrounding blank lines removed; nothing else changes. */
export function normalizeText(text: string): string {
  return text
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((l) => l.trimEnd())
    .join('\n')
    .replace(/^\n+/, '')
    .replace(/\n+$/, '');
}

const normalizeExpression = (e: string) => e.trim().replace(/\s+/g, ' ');

interface RawPackage {
  name: string;
  version: string;
  source: Source;
  declared: string;
  license: string;
  texts: LicenseText[];
  reference?: true;
  part?: string;
}

/** A crate that only runs at build time: named, not shipped. */
export interface BuildOnlyCrate {
  name: string;
  version: string;
  declared: string;
}

/** NOTICE, NOTICES.md, THIRDPARTYNOTICES...: any file whose name says it holds notices. */
const NOTICE_RE = /notice/i;
const LICENSE_FILE_RE = /^(licen[cs]e|copying)([-._].*)?$/i;

/** Notice files at the root of a package directory (Apache-2.0 section 4 d, bundled code). */
function noticeFiles(dir: string): LicenseText[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => NOTICE_RE.test(f) && statSync(join(dir, f)).isFile())
    .sort()
    .map((f) => ({ title: f, text: normalizeText(readFileSync(join(dir, f), 'utf8')) }));
}

interface CargoAboutJson {
  licenses: {
    id: string;
    name: string;
    text: string;
    used_by: { crate: { name: string; version: string } }[];
  }[];
  crates: { license: string; package: { name: string; version: string; manifest_path: string } }[];
}

/** Rust crates from `cargo about generate --format json` (about.toml chose the texts). */
export function cargoPackages(about: CargoAboutJson, accepted: readonly string[]): RawPackage[] {
  const key = (name: string, version: string) => `${name}@${version}`;
  const texts = new Map<string, { id: string; text: LicenseText }[]>();
  for (const l of about.licenses) {
    for (const u of l.used_by) {
      const k = key(u.crate.name, u.crate.version);
      const list = texts.get(k) ?? [];
      list.push({ id: l.id, text: { title: l.name, text: normalizeText(l.text) } });
      texts.set(k, list);
    }
  }
  return about.crates.map((c) => {
    const found = texts.get(key(c.package.name, c.package.version));
    if (found === undefined || found.length === 0) {
      throw new Error(`crate ${c.package.name} ${c.package.version}: no license text`);
    }
    const ids = [...new Set(found.map((f) => f.id))].sort((a, b) => accepted.indexOf(a) - accepted.indexOf(b));
    return {
      name: c.package.name,
      version: c.package.version,
      source: 'cargo' as const,
      declared: normalizeExpression(c.license),
      license: ids.join(' AND '),
      texts: [...found.map((f) => f.text), ...noticeFiles(dirname(c.package.manifest_path))],
    };
  });
}

/**
 * Separates the crates linked into the binaries (`shipped`: `name@version` from `cargo tree` without
 * procedural macros, scripts/ct/licenses.sh) from those that only run when NetSift is compiled.
 */
export function splitBuildOnly(
  crates: readonly RawPackage[],
  shipped: ReadonlySet<string>,
): { shipped: RawPackage[]; buildOnly: BuildOnlyCrate[] } {
  const out: RawPackage[] = [];
  const buildOnly: BuildOnlyCrate[] = [];
  for (const c of crates) {
    if (shipped.has(`${c.name}@${c.version}`)) out.push(c);
    else buildOnly.push({ name: c.name, version: c.version, declared: c.declared });
  }
  if (out.length === 0 && crates.length > 0) throw new Error('no shipped crate: is the --shipped list empty?');
  buildOnly.sort((a, b) => collator.compare(a.name, b.name) || collator.compare(a.version, b.version));
  return { shipped: out, buildOnly };
}

/** `name@version` lines of the `--shipped` file (blank lines ignored). */
export const parseShipped = (text: string): Set<string> =>
  new Set(
    text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l !== ''),
  );

/** The embedded fonts, their license text read from the repository. */
export function fontPackages(root: string): RawPackage[] {
  return EMBEDDED_FONTS.map((f) => ({
    name: f.name,
    version: f.version,
    source: 'font' as const,
    declared: f.license,
    license: f.license,
    texts: [{ title: 'SIL Open Font License 1.1', text: normalizeText(readFileSync(join(root, f.file), 'utf8')) }],
  }));
}

interface PackageLock {
  packages: Record<string, { version?: string; license?: string; dev?: boolean; devOptional?: boolean; optional?: boolean; link?: boolean }>;
}

/** Files of a package that hold license terms: LICENSE*, COPYING*, and `licenses/` (bundled code). */
function npmLicenseFiles(dir: string): LicenseText[] {
  const files: string[] = [];
  for (const f of readdirSync(dir).sort()) {
    const path = join(dir, f);
    const stat = statSync(path);
    // LICENSE.spdx is an SPDX document (metadata), not license terms.
    if (stat.isFile() && LICENSE_FILE_RE.test(f) && !/\.spdx$/i.test(f)) files.push(f);
    if (stat.isDirectory() && /^licen[cs]es$/i.test(f)) {
      for (const g of readdirSync(path).sort()) {
        if (statSync(join(path, g)).isFile()) files.push(`${f}/${g}`);
      }
    }
  }
  return files.map((f) => ({ title: f, text: normalizeText(readFileSync(join(dir, f), 'utf8')) }));
}

/**
 * npm packages of the UI bundle: every production entry of package-lock.json (not `dev`), read in
 * `uiDir/node_modules`. `reference` gives the text of a license for a package without license file.
 */
export function npmPackages(
  uiDir: string,
  accepted: readonly string[],
  reference: ReadonlyMap<string, LicenseText>,
): RawPackage[] {
  const lock = JSON.parse(readFileSync(join(uiDir, 'package-lock.json'), 'utf8')) as PackageLock;
  const out: RawPackage[] = [];
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === '' || entry.dev === true || entry.devOptional === true || entry.link === true) continue;
    const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
    const dir = join(uiDir, path);
    if (!existsSync(dir)) {
      // Optional packages of other platforms are not installed, and not shipped from this one.
      if (entry.optional === true) continue;
      throw new Error(`${name}: not installed in ui/node_modules (run npm ci)`);
    }
    const declared = normalizeExpression(entry.license ?? '');
    if (declared === '') throw new Error(`${name} ${entry.version ?? ''}: no license in package-lock.json`);
    const chosen = chooseLicenses(declared, accepted);
    if (chosen === null) throw new Error(`${name} ${entry.version ?? ''}: license not accepted: ${declared}`);
    let texts = npmLicenseFiles(dir);
    let isReference = false;
    if (texts.length === 0) {
      texts = chosen.map((l) => {
        const ref = reference.get(l);
        if (ref === undefined) throw new Error(`${name}: no license file and no reference text for ${l}`);
        return ref;
      });
      isReference = true;
    }
    out.push({
      name,
      version: entry.version ?? '',
      source: 'npm',
      declared,
      license: chosen.join(' AND '),
      texts: [...texts, ...noticeFiles(dir)],
      ...(isReference ? { reference: true as const } : {}),
    });
  }
  return out;
}

/**
 * `BUNDLED_DEV_CODE`: each development package with the part copied into the bundle, its license
 * file (cut at `until`). A package that is also a production entry is already listed whole.
 */
export function bundledDevPackages(
  uiDir: string,
  accepted: readonly string[],
  production: readonly RawPackage[],
): RawPackage[] {
  const lock = JSON.parse(readFileSync(join(uiDir, 'package-lock.json'), 'utf8')) as PackageLock;
  return BUNDLED_DEV_CODE.filter((b) => !production.some((p) => p.name === b.name)).map((b) => {
    const entry = lock.packages[`node_modules/${b.name}`];
    if (entry === undefined) throw new Error(`${b.name}: not in package-lock.json (BUNDLED_DEV_CODE is stale)`);
    const declared = normalizeExpression(entry.license ?? '');
    const chosen = chooseLicenses(declared, accepted);
    if (chosen === null) throw new Error(`${b.name} ${entry.version ?? ''}: license not accepted: ${declared}`);
    const dir = join(uiDir, 'node_modules', b.name);
    let text = readFileSync(join(dir, b.file), 'utf8');
    if (b.until !== undefined) {
      const end = text.indexOf(b.until);
      if (end < 0) throw new Error(`${b.name}: "${b.until}" not found in ${b.file}`);
      text = text.slice(0, end);
    }
    return {
      name: b.name,
      version: entry.version ?? '',
      source: 'npm' as const,
      declared,
      license: chosen.join(' AND '),
      texts: [{ title: b.file, text: normalizeText(text) }, ...noticeFiles(dir)],
      part: b.part,
    };
  });
}

/**
 * Reference texts by license id: the texts cargo-about synthesized from the SPDX list for crates
 * without a license file (no copyright line), used for npm packages in the same situation.
 */
export function referenceTexts(about: CargoAboutJson & { licenses: { source_path?: string }[] }): Map<string, LicenseText> {
  const refs = new Map<string, LicenseText>();
  for (const l of about.licenses) {
    if ((l.source_path ?? '') === '' && !refs.has(l.id)) refs.set(l.id, { title: l.name, text: normalizeText(l.text) });
  }
  return refs;
}

// --- Outputs ------------------------------------------------------------------------------

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });

/** Sorted packages and deduplicated texts, in a stable order. */
export function assemble(raw: RawPackage[]): ThirdPartyLicenses {
  const sorted = [...raw].sort(
    (a, b) =>
      collator.compare(a.name, b.name) ||
      a.name.localeCompare(b.name, 'en') ||
      collator.compare(a.version, b.version) ||
      a.source.localeCompare(b.source),
  );
  const texts: LicenseText[] = [];
  const index = new Map<string, number>();
  const packages = sorted.map((p) => {
    const ids: number[] = [];
    for (const t of p.texts) {
      const k = `${t.title}\0${t.text}`;
      let i = index.get(k);
      if (i === undefined) {
        i = texts.length;
        texts.push(t);
        index.set(k, i);
      }
      if (!ids.includes(i)) ids.push(i);
    }
    return {
      name: p.name,
      version: p.version,
      source: p.source,
      declared: p.declared,
      license: p.license,
      texts: ids,
      ...(p.reference === true ? { reference: true as const } : {}),
      ...(p.part === undefined ? {} : { part: p.part }),
    };
  });
  return { packages, texts };
}

const SOURCE_LABEL: Record<Source, string> = { cargo: 'Rust crate', npm: 'npm package', font: 'embedded font' };

/** Where to get the source code of a package at this version (MPL-2.0 section 3.2). */
export function sourceUrl(p: Pick<ThirdPartyPackage, 'name' | 'version' | 'source'>): string {
  switch (p.source) {
    case 'cargo':
      return `https://crates.io/crates/${p.name}/${p.version}`;
    case 'npm':
      return `https://www.npmjs.com/package/${p.name}/v/${p.version}`;
    case 'font':
      return FONT_SOURCE;
  }
}

/** Packages under a license that requires telling where their source code is (file-level copyleft). */
const SOURCE_REQUIRED = /\bMPL-2\.0\b/;

/** Plain-text licenses and notices shipped next to the binaries (THIRD_PARTY_LICENSES). */
export function noticesText(data: ThirdPartyLicenses, buildOnly: readonly BuildOnlyCrate[] = []): string {
  const out: string[] = [];
  const rule = '='.repeat(78);
  out.push(
    'NetSift - third-party software licenses and notices',
    '',
    'NetSift is licensed under the Apache License 2.0 (LICENSE, NOTICE).',
    'Source: https://github.com/TiotBenjy/pcap-analyzer',
    '',
    'NetSift includes the third-party software listed below; each package is followed by the',
    'number of the license texts and notices that apply to it, reproduced afterwards.',
    '',
    'IP geolocation by DB-IP (https://db-ip.com): the bundled country database',
    '(dbip-country-lite.mmdb) is licensed under the Creative Commons Attribution 4.0',
    'International license (https://creativecommons.org/licenses/by/4.0/).',
    '',
    'MAC address vendors: organization names from the IEEE Registration Authority public',
    'listings (MA-L, MA-M, MA-S and IAB, https://standards.ieee.org/products-programs/regauth/).',
    "Debian's ieee-data package records that the IEEE asserts no copyright in them.",
    '',
    rule,
    `Packages (${String(data.packages.length)})`,
    rule,
    '',
  );
  for (const p of data.packages) {
    const refs = p.texts.map((i) => `[${String(i + 1)}]`).join(' ');
    const kind = p.part === undefined ? SOURCE_LABEL[p.source] : `${SOURCE_LABEL[p.source]}, ${p.part} only`;
    out.push(`${p.name} ${p.version} (${kind}) - ${p.declared} - ${refs}`);
  }
  if (buildOnly.length > 0) {
    out.push(
      '',
      rule,
      `Build tools, not included (${String(buildOnly.length)})`,
      rule,
      '',
      'These Rust crates (procedural macros, and crates only they use) run when NetSift is',
      'compiled; they are not part of the binaries:',
      '',
      ...buildOnly.map((c) => `${c.name} ${c.version} - ${c.declared}`),
    );
  }
  const mpl = data.packages.filter((p) => SOURCE_REQUIRED.test(p.license));
  if (mpl.length > 0) {
    out.push(
      '',
      rule,
      'Source code of the MPL-2.0 packages',
      rule,
      '',
      'These packages are distributed in executable form under the Mozilla Public License 2.0;',
      'their source code, unmodified, is available at:',
      '',
      ...mpl.map((p) => `${p.name} ${p.version}: ${sourceUrl(p)}`),
    );
  }
  data.texts.forEach((t, i) => {
    const users = data.packages.filter((p) => p.texts.includes(i)).map((p) => `${p.name} ${p.version}`);
    out.push('', rule, `[${String(i + 1)}] ${t.title}`, `Used by: ${users.join(', ')}`, rule, '', t.text);
  });
  return `${out.join('\n')}\n`;
}

// --- Command line -------------------------------------------------------------------------

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const OUTPUT_JSON = 'ui/src/views/settings/licenses/third-party-licenses.json';
export const OUTPUT_TXT = 'THIRD_PARTY_LICENSES';

function main(argv: string[]): number {
  const arg = (name: string) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const cargoPath = arg('--cargo');
  const shippedPath = arg('--shipped');
  const check = argv.includes('--check');
  if (cargoPath === undefined || shippedPath === undefined) {
    console.error('usage: third-party-licenses.ts --cargo <cargo-about.json> --shipped <crates.txt> [--check]');
    return 2;
  }
  const accepted = acceptedFromAboutToml(readFileSync(join(ROOT, 'about.toml'), 'utf8'));
  const about = JSON.parse(readFileSync(cargoPath, 'utf8')) as CargoAboutJson;
  const crates = splitBuildOnly(cargoPackages(about, accepted), parseShipped(readFileSync(shippedPath, 'utf8')));
  const npmAccepted = [...accepted, ...NPM_EXTRA_LICENSES];
  const npm = npmPackages(join(ROOT, 'ui'), npmAccepted, referenceTexts(about));
  const data = assemble([
    ...crates.shipped,
    ...npm,
    ...bundledDevPackages(join(ROOT, 'ui'), npmAccepted, npm),
    ...fontPackages(ROOT),
  ]);
  const outputs: [string, string][] = [
    // Indented: a dependency change shows as a few changed lines, not one rewritten 400 KB line.
    [OUTPUT_JSON, `${JSON.stringify(data, null, 1)}\n`],
    [OUTPUT_TXT, noticesText(data, crates.buildOnly)],
  ];
  let stale = 0;
  for (const [file, content] of outputs) {
    const path = join(ROOT, file);
    const current = existsSync(path) ? readFileSync(path, 'utf8') : null;
    if (current === content) continue;
    if (check) {
      console.error(`licenses: ${file} is out of date (./x.sh licenses, then commit it)`);
      stale += 1;
    } else {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, content);
      console.warn(`licenses: ${file} written`);
    }
  }
  const counts = { cargo: 0, npm: 0, font: 0 };
  for (const p of data.packages) counts[p.source] += 1;
  console.warn(
    `licenses: ${String(counts.cargo)} crates (${String(crates.buildOnly.length)} build-only apart), ${String(counts.npm)} npm packages, ${String(counts.font)} fonts, ${String(data.texts.length)} texts${check && stale === 0 ? ', up to date' : ''}`,
  );
  return stale === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`licenses: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 1;
  }
}
