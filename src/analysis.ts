/**
 * Aggregations, filtering, performance and security analysis over an archive.
 *
 * Body decoding is asynchronous here: a capped inflate has to stop early on a
 * hostile or merely enormous `Content-Encoding`, and Node's synchronous zlib
 * entry points throw without returning the partial output that the Python
 * reference (with `decompressobj(..., max_len)`) keeps as a preview.
 */

import * as zlib from 'node:zlib';

import { HttpMessage, SazArchive, Session } from './saz.js';
import {
  charLength,
  decodeLatin1,
  parseHexStrict,
  roundTo,
  sliceChars,
  splitUrl,
  tryDecode,
  unsplitUrl,
} from './text.js';

const MAX_DECOMPRESS_BYTES = 64 * 1024 * 1024; // cap on decompressed preview/search

const CRLF2 = Buffer.from('\r\n', 'latin1');

// ---------------------------------------------------------------------------
// body decoding helpers
// ---------------------------------------------------------------------------

/** HTTP chunked transfer-encoding leaves a hex size line at the start of the wire body. */
function looksChunked(body: Buffer): boolean {
  if (body.length === 0) return false;
  const end = body.indexOf(CRLF2);
  if (end <= 0 || end > 8) return false;
  return parseHexStrict(body.subarray(0, end).toString('latin1')) !== null;
}

/** Decode HTTP chunked transfer-encoding; returns the body and whether it changed. */
function dechunk(body: Buffer): [Buffer, boolean] {
  const out: Buffer[] = [];
  let pos = 0;
  const n = body.length;
  for (;;) {
    if (pos >= n) break;
    const end = body.indexOf(CRLF2, pos);
    if (end === -1) break;
    const size = parseHexStrict(body.subarray(pos, end).toString('latin1'));
    if (size === null) break;
    if (size <= 0) break;
    const chunk = body.subarray(end + 2, end + 2 + size);
    if (chunk.length < size) break; // truncated chunk
    out.push(chunk);
    pos = end + 2 + size + 2;
  }
  if (out.length > 0) return [Buffer.concat(out), true];
  return [body, false];
}

type InflateKind = 'gzip' | 'zlib' | 'raw' | 'br';

function createInflate(kind: InflateKind) {
  switch (kind) {
    case 'gzip':
      return zlib.createGunzip();
    case 'zlib':
      return zlib.createInflate();
    case 'raw':
      return zlib.createInflateRaw();
    case 'br':
      return zlib.createBrotliDecompress();
  }
}

/**
 * Decompress with an output cap; never rejects.
 * Returns `null` on failure, otherwise the bytes decoded so far plus whether
 * the cap was reached — the pair Python reads off `unconsumed_tail` / `eof`.
 */
function inflateLimited(
  input: Buffer,
  kind: InflateKind,
  cap: number,
): Promise<{ data: Buffer; truncated: boolean } | null> {
  return new Promise((resolve) => {
    let stream: zlib.Gunzip | zlib.Inflate | zlib.InflateRaw | zlib.BrotliDecompress;
    try {
      stream = createInflate(kind);
    } catch {
      resolve(null);
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const settle = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolve(ok ? { data: Buffer.concat(chunks), truncated: total >= cap } : null);
    };

    stream.on('data', (piece: Buffer) => {
      if (total + piece.length > cap) {
        const keep = cap - total;
        if (keep > 0) {
          chunks.push(piece.subarray(0, keep));
          total = cap;
        }
        stream.destroy();
        settle(true);
        return;
      }
      chunks.push(piece);
      total += piece.length;
    });
    stream.on('error', () => settle(false));
    stream.on('close', () => settle(total > 0));
    stream.end(input);
  });
}

/** Return the decoded body plus a note. Untrusted/lying Content-Encoding is tolerated. */
async function decompressBody(
  body: Buffer,
  enc: string,
): Promise<{ body: Buffer; note: string | null }> {
  if (enc === 'gzip' || enc === 'x-gzip') {
    const out = await inflateLimited(body, 'gzip', MAX_DECOMPRESS_BYTES);
    if (out && out.data.length > 0) {
      return {
        body: out.data,
        note: 'gzip-decompressed' + (out.truncated ? ' (preview truncated >64MB)' : ''),
      };
    }
  } else if (enc === 'deflate') {
    // Servers label both zlib-wrapped and raw streams as "deflate"; try in the
    // same order as the reference (MAX_WBITS, then -MAX_WBITS).
    for (const kind of ['zlib', 'raw'] as const) {
      const out = await inflateLimited(body, kind, MAX_DECOMPRESS_BYTES);
      if (out && out.data.length > 0) {
        return {
          body: out.data,
          note: 'deflate-decompressed' + (out.truncated ? ' (preview truncated >64MB)' : ''),
        };
      }
    }
  }
  return { body, note: null };
}

export interface BodyView {
  text: string;
  note: string | null;
  /** The body could not be decoded as text: only a base64 preview is shown. */
  binary: boolean;
}

/** Best-effort decode of a message body for human inspection. */
export async function bodyAsText(
  msg: HttpMessage | null | undefined,
  maxChars = 20000,
): Promise<BodyView> {
  if (!msg) return { text: '', note: 'no message', binary: false };
  let body: Buffer = msg.body;
  let note: string | null = null;
  if (body.length === 0) return { text: '', note: 'empty body', binary: false };

  if (looksChunked(body)) {
    const [decoded, changed] = dechunk(body);
    body = decoded;
    if (changed) note = 'chunked-decoded';
  }

  const enc = (msg.contentEncoding ?? '').toLowerCase();
  if (enc === 'br') {
    // Node ships brotli, so the optional-import path of the Python version
    // ("install brotli to decode") no longer applies.
    const out = await inflateLimited(body, 'br', MAX_DECOMPRESS_BYTES);
    if (out && out.data.length > 0) {
      body = out.data;
      note = 'brotli-decompressed';
    }
  } else {
    const result = await decompressBody(body, enc);
    body = result.body;
    note = result.note;
  }

  let charset: string | null = null;
  const ct = msg.contentType ?? '';
  const m = /charset=([\w-]+)/i.exec(ct);
  if (m) charset = m[1] ?? null;

  for (const encName of [charset, 'utf-8', 'utf-16', 'latin-1']) {
    if (!encName) continue;
    const text = tryDecode(body, encName);
    if (text === null) continue;
    const truncated = charLength(text) > maxChars;
    return {
      text: sliceChars(text, maxChars) + (truncated ? '\n… [truncated]' : ''),
      note: note || encName,
      binary: false,
    };
  }

  const preview = body.subarray(0, maxChars).toString('base64');
  return {
    text: `<binary body, ${body.length} bytes; base64 preview: ${preview}${
      body.length > maxChars ? '…' : ''
    }>`,
    note: 'binary',
    binary: true,
  };
}

/** Decode a body for keyword search; never fails, may return raw latin-1. */
export async function looseText(
  body: Buffer,
  contentEncoding: string | null | undefined,
): Promise<string> {
  if (body.length === 0) return '';
  if (looksChunked(body)) body = dechunk(body)[0];
  const enc = (contentEncoding ?? '').toLowerCase();
  body = (await decompressBody(body, enc)).body;
  for (const e of ['utf-8', 'utf-16', 'latin-1']) {
    const text = tryDecode(body, e);
    if (text !== null) return text;
  }
  return decodeLatin1(body);
}

// ---------------------------------------------------------------------------
// statistics
// ---------------------------------------------------------------------------

class Counter {
  private readonly map = new Map<string | number, number>();

  add(key: string | number, by = 1): void {
    this.map.set(key, (this.map.get(key) ?? 0) + by);
  }

  /** Most frequent first; ties keep first-seen order, like CPython's Counter. */
  mostCommon(limit?: number): [string | number, number][] {
    const all = [...this.map.entries()];
    // Array#sort is stable, so equal counts retain insertion order.
    all.sort((a, b) => b[1] - a[1]);
    return limit === undefined ? all : all.slice(0, limit);
  }
}

/**
 * Counter → JSON object.
 *
 * Note: JavaScript re-orders integer-like object keys numerically, so numeric
 * keys such as status codes lose the most-common ordering. Values are correct;
 * only that one ordering hint differs from the Python output.
 */
function toObject(pairs: [string | number, number][]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [k, v] of pairs) out[String(k)] = v;
  return out;
}

function percentile(sorted: number[], pct: number): number {
  if (sorted.length === 0) return 0;
  const k = (sorted.length - 1) * pct;
  const f = Math.trunc(k);
  const c = Math.min(f + 1, sorted.length - 1);
  return sorted[f]! + (sorted[c]! - sorted[f]!) * (k - f);
}

export function sessionStats(archive: SazArchive, topN = 10): Record<string, unknown> {
  const methods = new Counter();
  const statuses = new Counter();
  const statusClass = new Counter();
  const hosts = new Counter();
  const paths = new Counter();
  const ctypes = new Counter();
  let up = 0;
  let down = 0;
  let noResponse = 0;
  const durations: number[] = [];
  const errors4xx: Record<string, unknown>[] = [];
  const errors5xx: Record<string, unknown>[] = [];
  let redirects = 0;

  for (const s of archive.sessions) {
    if (s.request) {
      methods.add(s.method || '?');
      up += s.request.body.length;
      hosts.add(s.host || '?');
      const url = s.url;
      if (url) {
        paths.add((splitUrl(url).path || '/').slice(0, 100));
      }
    }
    const code = s.statusCode;
    if (s.response) {
      if (code !== null) {
        statuses.add(code);
        statusClass.add(`${Math.floor(code / 100)}xx`);
        if (code >= 500) errors5xx.push(s.summary());
        else if (code >= 400) errors4xx.push(s.summary());
        else if (code >= 300) redirects += 1;
      }
      down += s.response.body.length;
      const ct = s.response.contentType;
      if (ct) ctypes.add(ct);
    } else {
      noResponse += 1;
    }
    const d = s.durationMs;
    if (d !== null) durations.push(d);
  }

  durations.sort((a, b) => a - b);
  let durStats: Record<string, unknown> | null = null;
  if (durations.length > 0) {
    const sum = durations.reduce((acc, v) => acc + v, 0);
    durStats = {
      count: durations.length,
      min_ms: roundTo(durations[0]!),
      max_ms: roundTo(durations[durations.length - 1]!),
      avg_ms: roundTo(sum / durations.length),
      p50_ms: roundTo(percentile(durations, 0.5)),
      p95_ms: roundTo(percentile(durations, 0.95)),
      p99_ms: roundTo(percentile(durations, 0.99)),
    };
  }

  return {
    archive: archive.path,
    total_sessions: archive.sessions.length,
    with_response: archive.sessions.length - noResponse,
    no_response: noResponse,
    with_websocket: archive.sessions.filter((s) => s.hasWs).length,
    traffic_up_bytes: up,
    traffic_down_bytes: down,
    traffic_total_bytes: up + down,
    method_distribution: toObject(methods.mostCommon()),
    status_class_distribution: toObject(statusClass.mostCommon()),
    top_status_codes: toObject(statuses.mostCommon(topN)),
    top_hosts: toObject(hosts.mostCommon(topN)),
    top_paths: toObject(paths.mostCommon(topN)),
    top_content_types: toObject(ctypes.mostCommon(topN)),
    redirects_3xx: redirects,
    errors_4xx_count: errors4xx.length,
    errors_5xx_count: errors5xx.length,
    errors_4xx_samples: errors4xx.slice(0, topN),
    errors_5xx_samples: errors5xx.slice(0, topN),
    duration_ms: durStats,
    slowest_sessions: slowRequests(archive, topN).sessions,
    warnings: archive.warnings,
  };
}

// ---------------------------------------------------------------------------
// filtering
// ---------------------------------------------------------------------------

export interface FilterOptions {
  host?: string | null;
  method?: string | null;
  status?: number | null;
  statusMin?: number | null;
  statusMax?: number | null;
  urlKeyword?: string | null;
  urlRegex?: string | null;
  reqBodyKeyword?: string | null;
  respBodyKeyword?: string | null;
  minSize?: number | null;
  maxSize?: number | null;
  minMs?: number | null;
  maxMs?: number | null;
  onlyErrors?: boolean;
  onlyRedirects?: boolean;
  onlySuccess?: boolean;
  withResponse?: boolean | null;
  websocket?: boolean | null;
  limit?: number;
}

export async function filterSessions(
  archive: SazArchive,
  options: FilterOptions = {},
): Promise<Record<string, unknown>> {
  const {
    host = null,
    method = null,
    status = null,
    statusMin = null,
    statusMax = null,
    urlKeyword = null,
    urlRegex = null,
    reqBodyKeyword = null,
    respBodyKeyword = null,
    minSize = null,
    maxSize = null,
    minMs = null,
    maxMs = null,
    onlyErrors = false,
    onlyRedirects = false,
    onlySuccess = false,
    withResponse = null,
    websocket = null,
    limit = 200,
  } = options;

  let pattern: RegExp | null = null;
  if (urlRegex !== null && urlRegex !== undefined) {
    if (urlRegex.length > 200) throw new Error('url_regex too long (max 200 characters)');
    try {
      pattern = new RegExp(urlRegex, 'i');
    } catch (exc) {
      throw new Error(`invalid url_regex: ${exc instanceof Error ? exc.message : String(exc)}`);
    }
  }

  const matched: Record<string, unknown>[] = [];
  for (const s of archive.sessions) {
    if (host && (!s.host || !s.host.toLowerCase().includes(host.toLowerCase()))) continue;
    if (method && (s.method ?? '').toUpperCase() !== method.toUpperCase()) continue;
    const code = s.statusCode;
    if (status !== null && status !== undefined && code !== status) continue;
    if (statusMin !== null && statusMin !== undefined && (code === null || code < statusMin)) continue;
    if (statusMax !== null && statusMax !== undefined && (code === null || code > statusMax)) continue;
    if (onlyErrors && (code === null || !(400 <= code && code < 600))) continue;
    if (onlyRedirects && (code === null || !(300 <= code && code < 400))) continue;
    if (onlySuccess && (code === null || !(200 <= code && code < 300))) continue;
    if (withResponse !== null && withResponse !== undefined && (s.response !== null) !== withResponse)
      continue;
    if (websocket !== null && websocket !== undefined && s.hasWs !== websocket) continue;
    const url = s.url ?? '';
    if (urlKeyword && !url.toLowerCase().includes(urlKeyword.toLowerCase())) continue;
    if (pattern && !pattern.test(url)) continue;
    const size = s.bodySize;
    if (minSize !== null && minSize !== undefined && size < minSize) continue;
    if (maxSize !== null && maxSize !== undefined && size > maxSize) continue;
    const dur = s.durationMs;
    if (minMs !== null && minMs !== undefined && (dur === null || dur < minMs)) continue;
    if (maxMs !== null && maxMs !== undefined && (dur === null || dur > maxMs)) continue;
    if (reqBodyKeyword) {
      const text = await looseText(s.request?.body ?? Buffer.alloc(0), s.request?.contentEncoding);
      if (!text.toLowerCase().includes(reqBodyKeyword.toLowerCase())) continue;
    }
    if (respBodyKeyword) {
      const text = await looseText(s.response?.body ?? Buffer.alloc(0), s.response?.contentEncoding);
      if (!text.toLowerCase().includes(respBodyKeyword.toLowerCase())) continue;
    }
    matched.push(s.summary());
  }

  const total = matched.length;
  return {
    total_matched: total,
    returned: Math.min(total, limit),
    sessions: matched.slice(0, limit),
  };
}

// ---------------------------------------------------------------------------
// performance
// ---------------------------------------------------------------------------

export function slowRequests(
  archive: SazArchive,
  topN = 10,
  minMs = 0,
): { count: number; sessions: Record<string, unknown>[] } {
  const ranked: [number, Session][] = [];
  for (const s of archive.sessions) {
    const d = s.durationMs;
    if (d !== null && d >= minMs) ranked.push([d, s]);
  }
  ranked.sort((a, b) => b[0] - a[0]);
  return { count: ranked.length, sessions: ranked.slice(0, topN).map(([, s]) => s.summary()) };
}

// ---------------------------------------------------------------------------
// security scan
// ---------------------------------------------------------------------------

const SECRET_PATTERNS: [string, RegExp][] = [
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['GitHub token', /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b/],
  ['OpenAI/Anthropic API key', /\bsk-[A-Za-z0-9_-]{20,}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Slack token', /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/],
  ['Stripe key', /\b(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{16,}\b/],
  [
    'JWT',
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  ],
  ['Private key (PEM)', /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/],
];

const SECRET_PARAM_SOURCE =
  '(api[_-]?key|apikey|secret|passwd|password|token|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|bearer)=([^&\\s"\']+)';
const SECRET_PARAM_RE = () => new RegExp(SECRET_PARAM_SOURCE, 'i');

const SENSITIVE_FILE_RE =
  /(?:^|\/)(?:\.env|config(?:uration)?\.(?:json|ya?ml|xml)|[^/]*\.pem|id_rsa|credentials?(?:\.\w+)?|secrets?\.\w+|\.htpasswd|web\.config)$/i;

const EMAIL_RE = () => /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CN_PHONE_RE = () => /(?<!\d)1[3-9]\d{9}(?!\d)/g;

/** Mask a secret so it stays recognisable without being usable. */
function mask(value: string): string {
  const chars = Array.from(value.trim());
  if (chars.length <= 8) return chars.length > 4 ? `${chars.slice(0, 2).join('')}…${chars.slice(-2).join('')}` : '…';
  return `${chars.slice(0, 4).join('')}…${chars.slice(-4).join('')}`;
}

/** Return `[kind, maskedMatch]` pairs found in a text blob. */
function scanText(text: string): [string, string][] {
  const found: [string, string][] = [];
  for (const [kind, pattern] of SECRET_PATTERNS) {
    const m = pattern.exec(text);
    if (m) found.push([kind, mask(m[0])]);
  }
  return found;
}

export interface Finding {
  level: 'high' | 'medium' | 'low';
  session: number;
  method: string | null;
  url: string | null;
  status: number | null;
  where: string;
  kind: string;
  detail: string;
}

export async function securityScan(archive: SazArchive, maxFindings = 200): Promise<Record<string, unknown>> {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  const add = (level: Finding['level'], sess: Session, where: string, kind: string, detail: string) => {
    const key = [level, sess.index, where, kind, detail].join('\u0000');
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      level,
      session: sess.index,
      method: sess.method,
      url: sess.url,
      status: sess.statusCode,
      where,
      kind,
      detail,
    });
  };

  for (const s of archive.sessions) {
    const url = s.url ?? '';
    const plainHttp = (s.scheme ?? '').toLowerCase() === 'http';

    // --- URL-based checks -------------------------------------------
    if (SENSITIVE_FILE_RE.test(url)) {
      add('medium', s, 'url', 'sensitive file exposed', mask(url));
    }
    const urlSecret = SECRET_PARAM_RE().exec(url);
    if (urlSecret) {
      add(
        'medium',
        s,
        'url',
        'credential in URL query parameter',
        `${urlSecret[1]}=${mask(urlSecret[2] ?? '')}`,
      );
    }

    const req = s.request;
    if (req) {
      // --- request header checks -------------------------------------
      const auth = req.header('Authorization');
      if (auth) {
        if (plainHttp) {
          add('high', s, 'request_header', 'credentials over cleartext HTTP', `Authorization: ${mask(auth)}`);
        } else {
          add('medium', s, 'request_header', 'Authorization header present', `Authorization: ${mask(auth)}`);
        }
      }
      for (const hname of ['X-Api-Key', 'X-Auth-Token', 'Proxy-Authorization', 'Api-Key']) {
        const v = req.header(hname);
        if (v) add('medium', s, 'request_header', `${hname} header present`, mask(v));
      }
      const cookie = req.header('Cookie');
      if (cookie && /(session|token|jwt|sid|auth|secret)/i.test(cookie)) {
        add('low', s, 'request_header', 'sensitive-name cookie', mask(cookie.slice(0, 120)));
      }
      if (plainHttp && cookie) {
        add('high', s, 'request_header', 'cookie over cleartext HTTP', mask(cookie.slice(0, 120)));
      }

      // --- request body / URL secret patterns ------------------------
      const reqText = await looseText(req.body, req.contentEncoding);
      for (const [kind, masked] of scanText(reqText)) {
        add('medium', s, 'request_body', kind, masked);
      }
      const bodySecret = SECRET_PARAM_RE().exec(reqText);
      if (bodySecret) {
        add(
          'medium',
          s,
          'request_body',
          'credential in request body',
          `${bodySecret[1]}=${mask(bodySecret[2] ?? '')}`,
        );
      }
    }

    const resp = s.response;
    if (resp) {
      // --- response header checks ------------------------------------
      for (const setCookie of resp.headerAll('Set-Cookie')) {
        if (!/\bSecure\b/i.test(setCookie)) {
          add('low', s, 'response_header', 'Set-Cookie without Secure flag', mask(setCookie.slice(0, 120)));
        }
        if (!/\bHttpOnly\b/i.test(setCookie)) {
          add('low', s, 'response_header', 'Set-Cookie without HttpOnly flag', mask(setCookie.slice(0, 120)));
        }
      }
      if (plainHttp && resp.statusCode === 200 && url.toLowerCase().includes('password')) {
        add('medium', s, 'response', 'login page over cleartext HTTP', mask(url));
      }

      // --- response body leakage -------------------------------------
      const respText = await looseText(resp.body, resp.contentEncoding);
      if (respText) {
        for (const [kind, masked] of scanText(respText)) {
          add('high', s, 'response_body', `secret leaked in response: ${kind}`, masked);
        }
        const emails = [...respText.matchAll(EMAIL_RE())].map((m) => m[0]);
        if (emails.length > 0) {
          add(
            'low',
            s,
            'response_body',
            'email address(es) in response (PII)',
            emails.length > 1
              ? `${mask(emails[0]!)} (+${emails.length - 1} more)`
              : mask(emails[0]!),
          );
        }
        const phones = [...respText.matchAll(CN_PHONE_RE())].map((m) => m[0]);
        if (phones.length > 0) {
          add(
            'low',
            s,
            'response_body',
            'Chinese mobile number(s) in response (PII)',
            phones.length > 1
              ? `${mask(phones[0]!)} (+${phones.length - 1} more)`
              : mask(phones[0]!),
          );
        }
      }
    }
  }

  const order: Record<string, number> = { high: 0, medium: 1, low: 2 };
  // Stable sort: equal (level, session) pairs keep discovery order.
  findings.sort((a, b) => (order[a.level] ?? 9) - (order[b.level] ?? 9) || a.session - b.session);

  const counts = new Counter();
  for (const f of findings) counts.add(f.level);
  return {
    scan_summary: {
      high: counts.mostCommon().find(([k]) => k === 'high')?.[1] ?? 0,
      medium: counts.mostCommon().find(([k]) => k === 'medium')?.[1] ?? 0,
      low: counts.mostCommon().find(([k]) => k === 'low')?.[1] ?? 0,
    },
    total_findings: findings.length,
    returned_findings: Math.min(findings.length, maxFindings),
    findings: findings.slice(0, maxFindings),
  };
}

// ---------------------------------------------------------------------------
// output redaction
// ---------------------------------------------------------------------------

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'auth_token',
  'refresh_token',
  'id_token',
  'secret',
  'client_secret',
  'password',
  'passwd',
  'pwd',
  'api_key',
  'apikey',
  'key',
  'sig',
  'signature',
  'authorization',
  'session',
  'code',
]);

/**
 * Mask values of sensitive query/fragment parameters (keeps path and param names).
 *
 * Used for list/filter/stats output so credentials are not echoed back
 * verbatim; `getSession` intentionally returns the full URL.
 */
export function redactUrl(url: string | null | undefined): string | null | undefined {
  if (!url) return url;
  try {
    const p = splitUrl(url);
    const parts = p.query.split('&').map((pair) => {
      const eq = pair.indexOf('=');
      if (eq === -1) return pair;
      const k = pair.slice(0, eq);
      const v = pair.slice(eq + 1);
      return `${k}=${SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) ? '***' : v}`;
    });
    const newQuery = parts.join('&');
    // Fragments may carry OAuth implicit credentials (#access_token=...)
    // Python's `re.sub` replaces every match; a non-global JS replace would
    // stop at the first one.
    const newFragment = p.fragment.replace(new RegExp(SECRET_PARAM_SOURCE, 'gi'), '$1=***');
    if (newQuery === p.query && newFragment === p.fragment) return url;
    return unsplitUrl({ ...p, query: newQuery, fragment: newFragment });
  } catch {
    return url;
  }
}
