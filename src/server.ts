/**
 * MCP server exposing Fiddler SAZ analysis as tools.
 *
 * Tool names, argument names and result shapes match the Python reference
 * (`hqzzzz/fiddler-mcp`) so existing prompts and session history keep working.
 */

import path from 'node:path';

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

import {
  bodyAsText,
  filterSessions,
  redactUrl,
  securityScan,
  sessionStats,
  slowRequests,
} from './analysis.js';
import { HttpMessage, loadArchive, SazArchive, Session } from './saz.js';

const INSTRUCTIONS =
  'Analyze Telerik Fiddler SAZ session archives. First call open_archive with the ' +
  'path to a .saz file, then use list_sessions / get_session / filter_sessions / ' +
  'session_stats / slow_requests / security_scan (passing the same saz_path). ' +
  'Archives are cached in memory by path; pass reload=true to re-parse.';

/** LRU cache: archive path → parsed archive (bounded, oldest evicted). */
const CACHE_MAX = 8;
const cache = new Map<string, SazArchive>();

async function getArchive(sazPath: string, reload = false): Promise<SazArchive> {
  const key = path.resolve(sazPath);
  if (!reload) {
    const hit = cache.get(key);
    if (hit) {
      cache.delete(key);
      cache.set(key, hit);
      return hit;
    }
  }
  const archive = await loadArchive(sazPath);
  cache.set(key, archive);
  while (cache.size > CACHE_MAX) {
    const oldest = cache.keys().next();
    if (oldest.done) break;
    cache.delete(oldest.value);
  }
  return archive;
}

function getSession(archive: SazArchive, index: number): Session {
  const sess = archive.byIndex(index);
  if (!sess) {
    const last = archive.sessions.length > 0 ? archive.sessions[archive.sessions.length - 1]!.index : 0;
    throw new Error(`Session #${index} not found in ${archive.path} (valid range: 1..${last}).`);
  }
  return sess;
}

/** Mask sensitive query-parameter values in summary dicts. */
function redact(items: Record<string, unknown>[]): Record<string, unknown>[] {
  for (const it of items) {
    const url = it['url'];
    if (typeof url === 'string') it['url'] = redactUrl(url) ?? null;
  }
  return items;
}

function clamp(value: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, Math.trunc(value)));
}

/** Build the full detail view for one session. */
async function sessionView(sess: Session, includeBody: boolean, maxBodyChars: number) {
  const msgView = async (msg: HttpMessage | null, emptyResponse = false) => {
    if (!msg) {
      if (emptyResponse) return { present: false, note: 'connection closed / empty response file' };
      return { present: false };
    }
    const view: Record<string, unknown> = {
      present: true,
      start_line: msg.startLine,
      http_version: msg.httpVersion,
      method: msg.method,
      url: msg.url,
      status_code: msg.statusCode,
      reason: msg.reason,
      headers: msg.headers.map(([k, v]) => [k, v]),
      content_type: msg.contentType,
      content_encoding: msg.contentEncoding,
      body_size: msg.body.length,
    };
    if (includeBody) view['body'] = await bodyAsText(msg, Math.max(1, maxBodyChars));
    return view;
  };

  return {
    summary: sess.summary(),
    request: await msgView(sess.request),
    response: await msgView(sess.response, sess.responseEmpty),
    timers: sess.timers,
    flags: sess.flags,
    has_websocket_messages: sess.hasWs,
  };
}

function json(value: unknown) {
  return { content: [{ type: 'text' as const, text: JSON.stringify(value) }] };
}

export function createServer(): McpServer {
  const server = new McpServer({ name: 'fiddler-mcp', version: '0.1.0' }, { instructions: INSTRUCTIONS });

  server.registerTool(
    'open_archive',
    {
      title: 'Open SAZ archive',
      description:
        'Parse a Fiddler .saz archive and return an overview. Archives are cached; use reload=true to re-read.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
        reload: z.boolean().optional().describe('Re-parse the file even if already cached.'),
      },
    },
    async ({ saz_path, reload }) => {
      const archive = await getArchive(saz_path, reload ?? false);
      return json({
        archive: archive.path,
        status: 'loaded',
        total_sessions: archive.sessions.length,
        with_response: archive.sessions.filter((s) => s.response !== null).length,
        no_response: archive.sessions.filter((s) => s.response === null && !s.responseEmpty).length,
        with_websocket: archive.sessions.filter((s) => s.hasWs).length,
        first_session_index: archive.sessions.length > 0 ? archive.sessions[0]!.index : null,
        last_session_index:
          archive.sessions.length > 0 ? archive.sessions[archive.sessions.length - 1]!.index : null,
        warnings: archive.warnings,
        hint: 'Use list_sessions, get_session, filter_sessions, session_stats, slow_requests, security_scan.',
      });
    },
  );

  server.registerTool(
    'list_sessions',
    {
      title: 'List sessions',
      description:
        'List sessions (method, URL, status, duration, size, process...) with pagination.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file (parsed on first use).'),
        limit: z.number().int().optional().describe('Max sessions to return (1-500).'),
        offset: z.number().int().optional().describe('Skip the first N sessions (pagination).'),
      },
    },
    async ({ saz_path, limit, offset }) => {
      const archive = await getArchive(saz_path);
      const take = clamp(limit ?? 50, 1, 500);
      const skip = clamp(offset ?? 0, 0, 1e9);
      const sessions = archive.sessions.slice(skip, skip + take);
      return json({
        total_sessions: archive.sessions.length,
        offset: skip,
        returned: sessions.length,
        sessions: redact(sessions.map((s) => s.summary())),
      });
    },
  );

  server.registerTool(
    'get_session',
    {
      title: 'Get session details',
      description:
        'Full details of one session: request & response start lines, headers, bodies, timers, flags. ' +
        'This is the only tool that returns the complete (unredacted) URL and bodies — intended for ' +
        'deep inspection of a specific session.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
        index: z.number().int().describe('Session number (1-based, as shown by list_sessions).'),
        include_body: z.boolean().optional().describe('Decode and show bodies (may be truncated).'),
        max_body_chars: z.number().int().optional().describe('Max chars of each decoded body to include.'),
      },
    },
    async ({ saz_path, index, include_body, max_body_chars }) => {
      const archive = await getArchive(saz_path);
      const sess = getSession(archive, index);
      return json(
        await sessionView(sess, include_body ?? true, Math.max(1, max_body_chars ?? 8000)),
      );
    },
  );

  server.registerTool(
    'filter_sessions',
    {
      title: 'Filter sessions',
      description:
        'Search/filter sessions by host, method, status, URL keyword or regex, body keywords, size and duration.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
        host: z.string().optional().describe('Substring match on Host[:port].'),
        method: z.string().optional().describe('HTTP method, e.g. GET/POST (case-insensitive).'),
        status: z.number().int().optional().describe('Exact status code.'),
        status_min: z.number().int().optional().describe('Minimum status code.'),
        status_max: z.number().int().optional().describe('Maximum status code.'),
        url_keyword: z.string().optional().describe('Case-insensitive substring of the URL.'),
        url_regex: z
          .string()
          .optional()
          .describe('Regular expression (JavaScript syntax, max 200 chars) matched against the URL.'),
        req_body_keyword: z.string().optional().describe('Substring search inside the decoded request body.'),
        resp_body_keyword: z
          .string()
          .optional()
          .describe('Substring search inside the decoded response body.'),
        min_size: z.number().int().optional().describe('Minimum request+response body size in bytes.'),
        max_size: z.number().int().optional().describe('Maximum request+response body size in bytes.'),
        min_ms: z.number().optional().describe('Minimum total duration in milliseconds.'),
        max_ms: z.number().optional().describe('Maximum total duration in milliseconds.'),
        only_errors: z.boolean().optional().describe('Only 4xx/5xx responses.'),
        only_redirects: z.boolean().optional().describe('Only 3xx responses.'),
        only_success: z.boolean().optional().describe('Only 2xx responses.'),
        with_response: z.boolean().optional().describe('True/False to require/forbid a response.'),
        websocket: z.boolean().optional().describe('True/False to require/forbid WebSocket messages.'),
        limit: z.number().int().optional().describe('Max sessions returned (1-1000).'),
      },
    },
    async (args) => {
      const archive = await getArchive(args.saz_path);
      const result = await filterSessions(archive, {
        host: args.host ?? null,
        method: args.method ?? null,
        status: args.status ?? null,
        statusMin: args.status_min ?? null,
        statusMax: args.status_max ?? null,
        urlKeyword: args.url_keyword ?? null,
        urlRegex: args.url_regex ?? null,
        reqBodyKeyword: args.req_body_keyword ?? null,
        respBodyKeyword: args.resp_body_keyword ?? null,
        minSize: args.min_size ?? null,
        maxSize: args.max_size ?? null,
        minMs: args.min_ms ?? null,
        maxMs: args.max_ms ?? null,
        onlyErrors: args.only_errors ?? false,
        onlyRedirects: args.only_redirects ?? false,
        onlySuccess: args.only_success ?? false,
        withResponse: args.with_response ?? null,
        websocket: args.websocket ?? null,
        limit: clamp(args.limit ?? 200, 1, 1000),
      });
      result['sessions'] = redact(result['sessions'] as Record<string, unknown>[]);
      return json(result);
    },
  );

  server.registerTool(
    'session_stats',
    {
      title: 'Session statistics',
      description:
        'Aggregate statistics: method/status/host distribution, traffic volume, duration percentiles, error samples.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
      },
    },
    async ({ saz_path }) => {
      const archive = await getArchive(saz_path);
      const stats = sessionStats(archive);
      stats['errors_4xx_samples'] = redact(stats['errors_4xx_samples'] as Record<string, unknown>[]);
      stats['errors_5xx_samples'] = redact(stats['errors_5xx_samples'] as Record<string, unknown>[]);
      stats['slowest_sessions'] = redact(stats['slowest_sessions'] as Record<string, unknown>[]);
      return json(stats);
    },
  );

  server.registerTool(
    'slow_requests',
    {
      title: 'Slowest requests',
      description:
        "Rank sessions by total duration (Fiddler TOTAL = ClientDoneResponse - ClientBeginRequest).",
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
        top_n: z.number().int().optional().describe('How many slowest sessions to return (1-100).'),
        min_ms: z.number().optional().describe('Only consider sessions slower than this threshold.'),
      },
    },
    async ({ saz_path, top_n, min_ms }) => {
      const archive = await getArchive(saz_path);
      const result = slowRequests(archive, clamp(top_n ?? 10, 1, 100), min_ms ?? 0);
      return json({ count: result.count, sessions: redact(result.sessions) });
    },
  );

  server.registerTool(
    'security_scan',
    {
      title: 'Security scan',
      description:
        'Scan traffic for security issues: cleartext credentials, secret tokens in URLs/bodies, cookie flags, sensitive files, PII leakage.',
      inputSchema: {
        saz_path: z.string().describe('Path to the .saz file.'),
        max_findings: z.number().int().optional().describe('Cap on reported findings (1-2000).'),
      },
    },
    async ({ saz_path, max_findings }) => {
      const archive = await getArchive(saz_path);
      const result = await securityScan(archive, clamp(max_findings ?? 200, 1, 2000));
      for (const f of result['findings'] as Record<string, unknown>[]) {
        if (typeof f['url'] === 'string') f['url'] = redactUrl(f['url']) ?? null;
      }
      return json(result);
    },
  );

  return server;
}

/** Start the stdio server. Never writes anything to stdout outside JSON-RPC. */
export async function main(): Promise<void> {
  const server = createServer();
  await server.connect(new StdioServerTransport());
}
