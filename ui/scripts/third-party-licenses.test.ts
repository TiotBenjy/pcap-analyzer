import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  acceptedFromAboutToml,
  alternatives,
  assemble,
  bundledDevPackages,
  cargoPackages,
  chooseLicenses,
  fontPackages,
  noticesText,
  normalizeText,
  npmPackages,
  OUTPUT_JSON,
  parseShipped,
  referenceTexts,
  sourceUrl,
  splitBuildOnly,
  type ThirdPartyLicenses,
  tomlStringArray,
} from './third-party-licenses';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const ACCEPTED = ['MIT', 'Apache-2.0', 'Apache-2.0 WITH LLVM-exception', 'BSD-3-Clause', 'ISC', 'Unicode-3.0'];

describe('SPDX expressions', () => {
  it('expands OR, AND, WITH and parentheses', () => {
    expect(alternatives('MIT')).toEqual([['MIT']]);
    expect(alternatives('MIT OR Apache-2.0')).toEqual([['MIT'], ['Apache-2.0']]);
    expect(alternatives('(MIT OR Apache-2.0) AND Unicode-3.0')).toEqual([
      ['MIT', 'Unicode-3.0'],
      ['Apache-2.0', 'Unicode-3.0'],
    ]);
    expect(alternatives('Apache-2.0 WITH LLVM-exception OR MIT')).toEqual([['Apache-2.0 WITH LLVM-exception'], ['MIT']]);
    expect(alternatives('Apache-2.0  or  MIT')).toEqual([['Apache-2.0'], ['MIT']]);
  });

  it('rejects malformed expressions', () => {
    for (const bad of ['', 'MIT OR', '(MIT', 'MIT)', 'AND MIT', 'MIT Apache-2.0']) {
      expect(() => alternatives(bad), bad).toThrow();
    }
  });

  it('chooses the preferred acceptable alternative', () => {
    expect(chooseLicenses('Apache-2.0 OR MIT', ACCEPTED)).toEqual(['MIT']);
    expect(chooseLicenses('BSD-3-Clause AND MIT', ACCEPTED)).toEqual(['MIT', 'BSD-3-Clause']);
    expect(chooseLicenses('GPL-3.0-only OR ISC', ACCEPTED)).toEqual(['ISC']);
    expect(chooseLicenses('GPL-3.0-only', ACCEPTED)).toBeNull();
    expect(chooseLicenses('MIT AND GPL-3.0-only', ACCEPTED)).toBeNull();
  });

  it('accepts exactly the licenses allowed by deny.toml', () => {
    const accepted = acceptedFromAboutToml(readFileSync(join(ROOT, 'about.toml'), 'utf8'));
    const allowed = tomlStringArray(readFileSync(join(ROOT, 'deny.toml'), 'utf8'), 'allow', 'licenses');
    expect(allowed.length).toBeGreaterThan(5);
    expect([...accepted].sort()).toEqual([...allowed].sort());
  });

  it('reads string arrays of a TOML section only', () => {
    const toml = 'allow = ["top"]\n[a]\nallow = [\n  "x", # "comment"\n  "y WITH z",\n]\n[b]\nallow = ["other"]\n';
    expect(tomlStringArray(toml, 'allow')).toEqual(['top']);
    expect(tomlStringArray(toml, 'allow', 'a')).toEqual(['x', 'y WITH z']);
    expect(tomlStringArray(toml, 'allow', 'b')).toEqual(['other']);
    expect(() => tomlStringArray(toml, 'allow', 'c')).toThrow(/no \[c\]/);
    expect(() => tomlStringArray(toml, 'deny', 'a')).toThrow(/no deny/);
  });

  it('reads the accepted licenses of about.toml in order', () => {
    const accepted = acceptedFromAboutToml(readFileSync(join(ROOT, 'about.toml'), 'utf8'));
    expect(accepted[0]).toBe('MIT');
    expect(accepted).toContain('Apache-2.0');
    expect(accepted).not.toContain('GPL-3.0-only');
  });
});

describe('texts', () => {
  it('normalizes line endings and surrounding blank lines only', () => {
    expect(normalizeText('\r\n\nMIT License  \r\n\r\n  Copyright (c) A\n\n')).toBe('MIT License\n\n  Copyright (c) A');
  });
});

describe('npm packages', () => {
  let dir: string;
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const write = (path: string, content: string) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), content);
  };
  const lock = (packages: Record<string, object>) => {
    write('package-lock.json', JSON.stringify({ packages: { '': { name: 'ui' }, ...packages } }));
  };
  const reference = new Map([['MIT', { title: 'MIT License', text: 'MIT reference text' }]]);

  it('keeps production packages and their license files, NOTICE and licenses/ included', () => {
    dir = mkdtempSync(join(tmpdir(), 'licenses-'));
    lock({
      'node_modules/a': { version: '1.0.0', license: 'MIT' },
      'node_modules/@s/b': { version: '2.0.0', license: 'Apache-2.0 OR MIT' },
      'node_modules/a/node_modules/c': { version: '0.1.0', license: 'ISC' },
      'node_modules/dev-only': { version: '1.0.0', license: 'GPL-3.0-only', dev: true },
      'node_modules/other-os': { version: '1.0.0', license: 'MIT', optional: true },
    });
    write('node_modules/a/LICENSE', 'MIT License\r\nCopyright A\r\n');
    write('node_modules/a/NOTICE', 'Notice of A');
    write('node_modules/a/THIRDPARTYNOTICES', 'Bundled code of A');
    write('node_modules/a/licenses/LICENSE-d3', 'ISC License d3');
    write('node_modules/@s/b/LICENSE-MIT', 'MIT B');
    write('node_modules/@s/b/LICENSE.spdx', 'SPDXVersion: SPDX-2.1');
    write('node_modules/a/node_modules/c/license.md', 'ISC C');
    const pkgs = npmPackages(dir, ACCEPTED, reference);
    expect(pkgs.map((p) => [p.name, p.version, p.license, p.texts.map((t) => t.title)])).toEqual([
      ['a', '1.0.0', 'MIT', ['LICENSE', 'licenses/LICENSE-d3', 'NOTICE', 'THIRDPARTYNOTICES']],
      ['@s/b', '2.0.0', 'MIT', ['LICENSE-MIT']],
      ['c', '0.1.0', 'ISC', ['license.md']],
    ]);
    expect(pkgs[0]?.texts[0]?.text).toBe('MIT License\nCopyright A');
  });

  it('reproduces the reference text when a package has no license file', () => {
    dir = mkdtempSync(join(tmpdir(), 'licenses-'));
    lock({ 'node_modules/bare': { version: '1.0.0', license: 'MIT OR Apache-2.0' } });
    write('node_modules/bare/LICENSE.spdx', 'SPDXVersion: SPDX-2.1');
    const [pkg] = npmPackages(dir, ACCEPTED, reference);
    expect(pkg?.reference).toBe(true);
    expect(pkg?.texts).toEqual([{ title: 'MIT License', text: 'MIT reference text' }]);
  });

  it('fails on a license outside the allow-list, a missing license or a missing package', () => {
    dir = mkdtempSync(join(tmpdir(), 'licenses-'));
    write('node_modules/x/LICENSE', 'text');
    lock({ 'node_modules/x': { version: '1.0.0', license: 'GPL-3.0-only' } });
    expect(() => npmPackages(dir, ACCEPTED, reference)).toThrow(/not accepted/);
    lock({ 'node_modules/x': { version: '1.0.0' } });
    expect(() => npmPackages(dir, ACCEPTED, reference)).toThrow(/no license/);
    lock({ 'node_modules/y': { version: '1.0.0', license: 'MIT' } });
    expect(() => npmPackages(dir, ACCEPTED, reference)).toThrow(/not installed/);
    lock({ 'node_modules/x': { version: '1.0.0', license: 'BSD-3-Clause' } });
    rmSync(join(dir, 'node_modules/x/LICENSE'));
    expect(() => npmPackages(dir, ACCEPTED, reference)).toThrow(/no reference text for BSD-3-Clause/);
  });

  it('adds the part of development packages copied into the bundle, license cut before bundled ones', () => {
    dir = mkdtempSync(join(tmpdir(), 'licenses-'));
    lock({
      'node_modules/tailwindcss': { version: '4.1.16', license: 'MIT', dev: true },
      'node_modules/vite': { version: '7.3.8', license: 'MIT', dev: true },
    });
    write('node_modules/tailwindcss/LICENSE', 'MIT License\nCopyright (c) Tailwind Labs, Inc.');
    write('node_modules/vite/LICENSE.md', '# Vite core license\nMIT Vite\n\n# Licenses of bundled dependencies\nOthers');
    expect(npmPackages(dir, ACCEPTED, reference)).toEqual([]);
    const dev = bundledDevPackages(dir, ACCEPTED, []);
    expect(dev.map((p) => [p.name, p.version, p.license, p.part, p.texts.map((t) => t.text)])).toEqual([
      ['tailwindcss', '4.1.16', 'MIT', 'preflight.css (base styles)', ['MIT License\nCopyright (c) Tailwind Labs, Inc.']],
      ['vite', '7.3.8', 'MIT', 'modulepreload polyfill and preload helper', ['# Vite core license\nMIT Vite']],
    ]);
    const txt = noticesText(assemble(dev));
    expect(txt).toContain('tailwindcss 4.1.16 (npm package, preflight.css (base styles) only) - MIT - [1]');
    expect(txt).not.toContain('Others');
    // Already a production package: listed whole, not twice.
    const whole = { name: 'vite', version: '7.3.8', source: 'npm' as const, declared: 'MIT', license: 'MIT', texts: [] };
    expect(bundledDevPackages(dir, ACCEPTED, [whole]).map((p) => p.name)).toEqual(['tailwindcss']);
    write('node_modules/vite/LICENSE.md', 'MIT Vite');
    expect(() => bundledDevPackages(dir, ACCEPTED, [])).toThrow(/not found in LICENSE.md/);
    lock({ 'node_modules/vite': { version: '7.3.8', license: 'MIT', dev: true } });
    expect(() => bundledDevPackages(dir, ACCEPTED, [])).toThrow(/tailwindcss: not in package-lock.json/);
  });
});

describe('crates', () => {
  const about = {
    licenses: [
      { id: 'MIT', name: 'MIT License', text: 'MIT X\n', source_path: '/r/x/LICENSE-MIT', used_by: [{ crate: { name: 'x', version: '1.0.0' } }] },
      {
        id: 'Unicode-3.0',
        name: 'Unicode License v3',
        text: 'Unicode',
        source_path: '/r/x/LICENSE-UNICODE',
        used_by: [{ crate: { name: 'x', version: '1.0.0' } }],
      },
      { id: 'MIT', name: 'MIT License', text: 'MIT template', source_path: '', used_by: [{ crate: { name: 'y', version: '0.2.0' } }] },
    ],
    crates: [
      { license: '(MIT OR Apache-2.0) AND Unicode-3.0', package: { name: 'x', version: '1.0.0', manifest_path: '/nonexistent/x/Cargo.toml' } },
      { license: 'MIT', package: { name: 'y', version: '0.2.0', manifest_path: '/nonexistent/y/Cargo.toml' } },
    ],
  };

  it('takes the texts chosen by cargo-about', () => {
    const pkgs = cargoPackages(about, ACCEPTED);
    expect(pkgs.map((p) => [p.name, p.declared, p.license, p.texts.length])).toEqual([
      ['x', '(MIT OR Apache-2.0) AND Unicode-3.0', 'MIT AND Unicode-3.0', 2],
      ['y', 'MIT', 'MIT', 1],
    ]);
    expect(referenceTexts(about).get('MIT')).toEqual({ title: 'MIT License', text: 'MIT template' });
  });

  it('names apart the crates that only run at build time', () => {
    const shipped = parseShipped('x@1.0.0\n\nnetsift-desktop@0.6.0\n');
    const split = splitBuildOnly(cargoPackages(about, ACCEPTED), shipped);
    expect(split.shipped.map((p) => p.name)).toEqual(['x']);
    expect(split.buildOnly).toEqual([{ name: 'y', version: '0.2.0', declared: 'MIT' }]);
    const txt = noticesText(assemble(split.shipped), split.buildOnly);
    expect(txt).toContain('Packages (1)');
    expect(txt).toContain('Build tools, not included (1)');
    expect(txt).toContain('\ny 0.2.0 - MIT\n');
    expect(txt).not.toContain('MIT template');
    // Another version of a shipped crate is not shipped.
    expect(splitBuildOnly(cargoPackages(about, ACCEPTED), parseShipped('x@1.0.1\ny@0.2.0')).buildOnly.map((c) => c.name)).toEqual(['x']);
    expect(() => splitBuildOnly(cargoPackages(about, ACCEPTED), new Set())).toThrow(/no shipped crate/);
  });

  it('fails on a crate without license text', () => {
    expect(() =>
      cargoPackages({ ...about, crates: [{ license: 'MIT', package: { name: 'z', version: '1.0.0', manifest_path: '/z' } }] }, ACCEPTED),
    ).toThrow(/z 1.0.0: no license text/);
  });
});

describe('outputs', () => {
  const shared = { title: 'MIT License', text: 'MIT shared' };
  const data = assemble([
    { name: 'zeta', version: '1.0.0', source: 'cargo', declared: 'MIT', license: 'MIT', texts: [shared] },
    { name: 'Alpha', version: '10.0.0', source: 'npm', declared: 'MIT', license: 'MIT', texts: [shared] },
    { name: 'alpha', version: '9.1.0', source: 'cargo', declared: 'ISC', license: 'ISC', texts: [{ title: 'ISC', text: 'ISC A' }] },
  ]);

  it('sorts packages and deduplicates texts', () => {
    expect(data.packages.map((p) => `${p.name} ${p.version} ${p.texts.join(',')}`)).toEqual([
      'alpha 9.1.0 0',
      'Alpha 10.0.0 1',
      'zeta 1.0.0 1',
    ]);
    expect(data.texts).toEqual([{ title: 'ISC', text: 'ISC A' }, shared]);
  });

  it('writes plain-text notices with the users of each text', () => {
    const txt = noticesText(data);
    expect(txt).toContain('Packages (3)');
    expect(txt).toContain('Alpha 10.0.0 (npm package) - MIT - [2]');
    expect(txt).toContain('[2] MIT License\nUsed by: Alpha 10.0.0, zeta 1.0.0');
    expect(txt).toContain('DB-IP');
    expect(txt).toContain('IEEE Registration Authority');
    expect(txt).toContain('Apache License 2.0 (LICENSE, NOTICE)');
    expect(txt).not.toContain('MPL-2.0 packages');
    expect(txt.endsWith('MIT shared\n')).toBe(true);
  });

  it('says where to get the source code of MPL-2.0 packages', () => {
    const mpl = assemble([
      { name: 'cssparser', version: '0.37.0', source: 'cargo', declared: 'MPL-2.0', license: 'MPL-2.0', texts: [{ title: 'MPL', text: 'MPL' }] },
      { name: 'dual', version: '1.0.0', source: 'cargo', declared: 'MIT OR MPL-2.0', license: 'MIT', texts: [{ title: 'MIT', text: 'MIT' }] },
      { name: 'web', version: '2.0.0', source: 'npm', declared: 'MPL-2.0', license: 'MPL-2.0', texts: [{ title: 'MPL', text: 'MPL' }] },
    ]);
    const txt = noticesText(mpl);
    expect(txt).toContain('Source code of the MPL-2.0 packages');
    expect(txt).toContain('cssparser 0.37.0: https://crates.io/crates/cssparser/0.37.0');
    expect(txt).toContain('web 2.0.0: https://www.npmjs.com/package/web/v/2.0.0');
    // MIT chosen: the MPL-2.0 alternative does not apply.
    expect(txt).not.toContain('dual 1.0.0: https://');
    expect(sourceUrl({ name: '@s/b', version: '1.0.0', source: 'npm' })).toBe('https://www.npmjs.com/package/@s/b/v/1.0.0');
  });

  it('the committed list has well-formed references', () => {
    const committed = JSON.parse(readFileSync(join(ROOT, OUTPUT_JSON), 'utf8')) as ThirdPartyLicenses;
    expect(committed.packages.length).toBeGreaterThan(100);
    for (const p of committed.packages) {
      expect(p.texts.length, p.name).toBeGreaterThan(0);
      for (const i of p.texts) expect(committed.texts[i], `${p.name} text ${String(i)}`).toBeDefined();
    }
    expect(committed.packages.some((p) => p.source === 'npm' && p.name === 'react')).toBe(true);
    expect(committed.packages.some((p) => p.source === 'cargo' && p.name === 'tauri')).toBe(true);
    expect(committed.packages.some((p) => p.source === 'font' && p.name === 'IBM Plex Sans')).toBe(true);
    // Procedural macros run at build time: not listed as shipped.
    for (const macro of ['serde_derive', 'thiserror-impl', 'tauri-macros']) {
      expect(committed.packages.some((p) => p.source === 'cargo' && p.name === macro), macro).toBe(false);
    }
    expect(committed.packages.find((p) => p.name === 'tailwindcss')?.part).toBe('preflight.css (base styles)');
    expect(committed.packages.find((p) => p.name === 'vite')?.part).toBe('modulepreload polyfill and preload helper');
  });
});

describe('embedded fonts', () => {
  it('lists the fonts of the binary with their license file', () => {
    const fonts = fontPackages(ROOT);
    expect(fonts.map((f) => f.name)).toEqual(['IBM Plex Mono', 'IBM Plex Sans']);
    for (const f of fonts) {
      expect(f.source).toBe('font');
      expect(f.license).toBe('OFL-1.1');
      expect(f.texts[0]?.text).toContain('SIL OPEN FONT LICENSE Version 1.1');
      expect(f.texts[0]?.text).toContain('Reserved Font Name "Plex"');
    }
    const txt = noticesText(assemble(fonts));
    expect(txt).toContain('IBM Plex Sans 1.3.6 (embedded font) - OFL-1.1 - [1]');
    expect(sourceUrl(fonts[0] ?? { name: '', version: '', source: 'font' })).toBe('https://github.com/IBM/plex');
  });
});
