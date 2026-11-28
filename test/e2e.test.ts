/**
 * End-to-end: launch the built server over stdio and call the tools through the
 * real MCP protocol — the same path `@deepseek-ai/dsh-mcp-client` takes.
 *
 * Two launch forms are covered:
 *   1. `node dist/cli.js` (the package `bin`), and
 *   2. the exact form `cordis.patch.yml` uses: `node -e
 *      "import('dsh-fiddler-mcp/server').then(m => m.main())"` with the working
 *      directory set to a directory whose `node_modules` contains the package.
 *      A junction/link stands in for the profile's installed copy.
 */

import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { afterAll, describe, expect, it } from 'vitest';

import { scratchArchive } from './fixture.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const cliPath = path.join(repoRoot, 'dist', 'cli.js');

const TOOL_NAMES = [
  'open_archive',
  'list_sessions',
  'get_session',
  'filter_sessions',
  'session_stats',
  'slow_requests',
  'security_scan',
];

type ToolResult = {
  isError?: boolean;
  content: { type: string; text?: string }[];
};

const textOf = (r: ToolResult) => r.content[0]?.text ?? '';
const jsonOf = <T = Record<string, unknown>>(r: ToolResult): T => JSON.parse(textOf(r)) as T;

async function connect(command: string, args: string[], cwd: string): Promise<Client> {
  const client = new Client({ name: 'fiddler-mcp-test', version: '0.0.0' });
  await client.connect(new StdioClientTransport({ command, args, cwd }));
  return client;
}

/** Assert the whole tool surface behaves for one launch form. */
async function exercise(label: string, client: Client): Promise<void> {
  const sazPath = scratchArchive(`${label}.saz`);

  const tools = await client.listTools();
  const names = new Set(tools.tools.map((t) => t.name));
  for (const expected of TOOL_NAMES) {
    expect(names.has(expected), `${label}: missing tool ${expected}`).toBe(true);
  }

  const opened = jsonOf(await client.callTool({ name: 'open_archive', arguments: { saz_path: sazPath } }));
  expect(opened['total_sessions']).toBe(3);
  expect(opened['status']).toBe('loaded');

  const listed = jsonOf(
    await client.callTool({ name: 'list_sessions', arguments: { saz_path: sazPath, limit: 10 } }),
  );
  expect(listed['returned']).toBe(3);
  const sessions = listed['sessions'] as Record<string, unknown>[];
  expect(sessions[0]!['index']).toBe(1);
  // Sensitive query params are redacted in list output.
  expect(String(sessions[0]!['url'])).toContain('token=***');

  const detail = jsonOf(
    await client.callTool({ name: 'get_session', arguments: { saz_path: sazPath, index: 1 } }),
  );
  expect((detail['summary'] as Record<string, unknown>)['method']).toBe('GET');
  const response = detail['response'] as Record<string, Record<string, unknown>>;
  expect(response['body']!['note']).toBe('gzip-decompressed');
  // get_session intentionally keeps the full URL for deep inspection.
  expect(String((detail['summary'] as Record<string, unknown>)['url'])).toContain('token=abc123secret');

  const filtered = jsonOf(
    await client.callTool({
      name: 'filter_sessions',
      arguments: { saz_path: sazPath, url_keyword: 'login' },
    }),
  );
  expect((filtered['sessions'] as Record<string, unknown>[]).map((s) => s['index'])).toEqual([2]);

  // A negative limit must be clamped, not crash.
  const clamped = jsonOf(
    await client.callTool({
      name: 'filter_sessions',
      arguments: { saz_path: sazPath, url_keyword: 'example', limit: -5 },
    }),
  );
  expect(clamped['total_matched']).toBe(3);
  const returned = clamped['returned'] as number;
  expect(returned).toBeGreaterThanOrEqual(1);
  expect(returned).toBeLessThanOrEqual(1000);

  const stats = jsonOf(await client.callTool({ name: 'session_stats', arguments: { saz_path: sazPath } }));
  expect(stats['total_sessions']).toBe(3);
  expect((stats['method_distribution'] as Record<string, number>)['GET']).toBe(2);

  const slow = jsonOf(
    await client.callTool({ name: 'slow_requests', arguments: { saz_path: sazPath, top_n: 1 } }),
  );
  expect((slow['sessions'] as Record<string, unknown>[])[0]!['index']).toBe(1);

  const scan = jsonOf(await client.callTool({ name: 'security_scan', arguments: { saz_path: sazPath } }));
  expect((scan['scan_summary'] as Record<string, number>)['high']).toBeGreaterThanOrEqual(2);

  // An unknown session index must yield a readable error, not a crash.
  const missing = await client.callTool({
    name: 'get_session',
    arguments: { saz_path: sazPath, index: 999 },
  });
  expect(missing.isError).toBe(true);
  expect(textOf(missing as ToolResult)).toContain('not found');
}

describe('MCP end to end', () => {
  const created: string[] = [];
  afterAll(() => {
    for (const dir of created) rmSync(dir, { recursive: true, force: true });
  });

  it('serves every tool through the package bin', async () => {
    const client = await connect(process.execPath, [cliPath], repoRoot);
    try {
      await exercise('bin', client);
    } finally {
      await client.close();
    }
  }, 60_000);

  it('serves every tool through the bundle launch form', async () => {
    // Stand in for DSH_PROFILE_DIR with the package installed under node_modules.
    const root = mkdtempSync(path.join(os.tmpdir(), 'fiddler-launch-'));
    const modules = path.join(root, 'node_modules');
    mkdirSync(modules, { recursive: true });
    const linkPath = path.join(modules, 'dsh-fiddler-mcp');
    rmSync(linkPath, { recursive: true, force: true });
    symlinkSync(repoRoot, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
    created.push(root);

    const client = await connect(
      process.execPath,
      ['-e', "import('dsh-fiddler-mcp/server').then((m) => m.main())"],
      root,
    );
    try {
      await exercise('bundle', client);
    } finally {
      await client.close();
    }
  }, 60_000);
});
