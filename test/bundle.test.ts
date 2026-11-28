/**
 * Packaging contract for a DeepSeek Harness bundle.
 *
 * DSH reads the manifest, the patch, the locale resources and the icon without
 * activating the plugin, so a wrong path here shows up as a broken plugin row
 * rather than a test failure. These assertions keep the two in step.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { DOMParser } from '@xmldom/xmldom';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string): string => readFileSync(path.join(repoRoot, rel), 'utf8');

const pkg = JSON.parse(read('package.json')) as {
  name: string;
  private?: boolean;
  exports: Record<string, string>;
  files: string[];
  bin: Record<string, string>;
  dsh?: { bundle?: { patch?: string } };
  publishConfig?: { registry?: string; access?: string };
};

/** Cordis extends YAML with `!!js`; for validation the expression text is enough. */
const jsTag = {
  kind: 'scalar' as const,
  tag: 'tag:yaml.org,2002:js',
  resolve: (value: string) => value,
};

interface PatchRow {
  insert: {
    id: string;
    name: string;
    config: Record<string, unknown> & { args?: string[] };
  }[];
}

describe('bundle manifest', () => {
  it('declares the patch and ships the file it names', () => {
    expect(pkg.dsh?.bundle?.patch).toBe('./cordis.patch.yml');
    expect(existsSync(path.join(repoRoot, 'cordis.patch.yml'))).toBe(true);
  });

  it('is publishable and pinned to the public npm registry', () => {
    expect(pkg.private).toBeUndefined();
    expect(pkg.publishConfig?.registry).toBe('https://registry.npmjs.org');
    expect(pkg.publishConfig?.access).toBe('public');
  });

  it('exports the subpath the patch imports plus the display resources', () => {
    expect(pkg.exports['./server']).toBe('./dist/server.js');
    expect(pkg.exports['./locale/*.json']).toBeDefined();
    expect(pkg.exports['./icon']).toBe('./icon.svg');
    expect(existsSync(path.join(repoRoot, pkg.exports['./server']))).toBe(true);
    expect(existsSync(path.join(repoRoot, pkg.bin['dsh-fiddler-mcp']))).toBe(true);
  });

  it('lists every runtime asset under files', () => {
    for (const entry of pkg.files) {
      if (entry.includes('*')) continue;
      expect(existsSync(path.join(repoRoot, entry)), `files entry ${entry}`).toBe(true);
    }
    for (const locale of ['en', 'zh']) {
      expect(existsSync(path.join(repoRoot, `locale/${locale}.json`)), `locale/${locale}`).toBe(true);
    }
  });
});

describe('cordis.patch.yml', () => {
  const rows = parse(read('cordis.patch.yml'), { customTags: [jsTag] }) as PatchRow[];
  const row = rows[0]!.insert[0]!;

  it('inserts one mcp-client row', () => {
    expect(rows).toHaveLength(1);
    expect(rows[0]!.insert).toHaveLength(1);
    expect(row.name).toBe('@deepseek-ai/dsh-mcp-client');
    expect(row.id).toBe('dsh-fiddler-mcp');
  });

  it('connects over stdio to the installed copy of this package', () => {
    const config = row.config;
    expect(config['serverName']).toBe('fiddler');
    expect(config['transport']).toBe('stdio');
    // Run the Host's own Node: Electron needs ELECTRON_RUN_AS_NODE, plain Node ignores it.
    expect(config['command']).toBe('process.execPath');
    const env = config['env'] as Record<string, string>;
    expect(env['ELECTRON_RUN_AS_NODE']).toBe('1');
    // A bare specifier resolves against `cwd`, which must be the profile directory.
    expect(String(config['cwd'])).toContain('DSH_PROFILE_DIR');
    const args = config['args'] as string[];
    expect(args[0]).toBe('-e');
    expect(args[1]).toContain("import('dsh-fiddler-mcp/server')");
    expect(args[1]).toContain('main()');
    expect(config['failOnStartupError']).toBe(true);
  });

  it('uses a server name the bridge accepts', () => {
    expect(String(row.config['serverName'])).toMatch(/^[A-Za-z0-9_-]{1,32}$/);
  });
});

describe('display resources', () => {
  const locales = ['en', 'zh'] as const;

  it.each(locales)('%s has title, description and a detail document that exists', (locale) => {
    const meta = JSON.parse(read(`locale/${locale}.json`)).meta as Record<string, string>;
    expect(meta.title?.trim().length).toBeGreaterThan(0);
    expect(meta.description?.trim().length).toBeGreaterThan(40);
    expect(meta.detail).toBeDefined();
    const docPath = path.join(repoRoot, 'docs', path.basename(meta.detail!));
    expect(existsSync(docPath), meta.detail).toBe(true);
  });

  it('keeps each detail document to the single feature image', () => {
    for (const doc of ['docs/DETAIL.md', 'docs/DETAIL.zh.md']) {
      const lines = read(doc)
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l !== '');
      expect(lines, doc).toHaveLength(1);
      const image = /^\!\[(.+)\]\((.+)\)$/.exec(lines[0]!);
      expect(image, doc).not.toBeNull();
      expect(image![1]!.trim().length).toBeGreaterThan(0);
      expect(existsSync(path.join(repoRoot, 'docs', image![2]!)), image![2]).toBe(true);
    }
  });

  it('ships a well-formed icon inside the size limit', () => {
    const file = path.join(repoRoot, 'icon.svg');
    const bytes = statSync(file).size;
    expect(bytes).toBeLessThan(256 * 1024);
    const text = read('icon.svg');
    expect(text).toContain('<svg');
    // An icon that cannot decode silently falls back to default artwork.
    const errors: string[] = [];
    const doc = new DOMParser({ onError: (level, message) => errors.push(`${level}: ${message}`) })
      .parseFromString(text, 'image/svg+xml');
    expect(errors.filter((e) => e.startsWith('error'))).toEqual([]);
    expect(doc.documentElement.tagName).toBe('svg');
  });
});
