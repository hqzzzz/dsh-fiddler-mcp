/**
 * Parse Telerik Fiddler SAZ session archives.
 *
 * SAZ is a ZIP container. Inside it:
 *   - `raw/<N>_c.txt`  : the client request  (request line + headers + body)
 *   - `raw/<N>_s.txt`  : the server response (status line + headers + body)
 *   - `raw/<N>_m.xml`  : session metadata (SessionTimers + SessionFlags)
 *   - `raw/<N>_w.txt`  : optional WebSocket messages
 *   - `_index.htm`     : optional HTML index (used best-effort for comments)
 *
 * Headers/body are separated by CRLF / CRLFCRLF. Bodies are raw wire bytes and
 * may be compressed (Content-Encoding). Files may carry a UTF-8 BOM or be empty
 * (empty response = connection closed).
 */

import { parseIndexHtml, parseMeta } from './xml.js';
import { BOM, parseIsoTimestamp, splitUrl, tryDecode } from './text.js';
import { ZipArchive, type ZipEntryInfo } from './zip.js';

const RAW_RE = /^(?:raw\/)?(\d+)_([cs])\.txt$/i;
const META_RE = /^(?:raw\/)?(\d+)_m\.xml$/i;
const WS_RE = /^(?:raw\/)?(\d+)_w\.txt$/i;
const REQUEST_LINE_RE = /^(\S+)\s+(.+?)\s+(HTTP\/\d(?:\.\d)?)$/;
const STATUS_LINE_RE = /^HTTP\/(\d(?:\.\d)?)\s+(\d{3})(?:\s+(.*))?$/;

const CRLF = Buffer.from('\r\n', 'latin1');
const HEADER_SEP = Buffer.from('\r\n\r\n', 'latin1');
const LF_LF = Buffer.from('\n\n', 'latin1');
const LF = Buffer.from('\n', 'latin1');

/**
 * Defensive limits: a single zip entry larger than this is skipped (avoid OOM
 * on accidental giant files); decompression previews are capped separately in
 * `bodyAsText`.
 */
const MAX_ZIP_ENTRY = 512 * 1024 * 1024;
/** Generous cap for `_m.xml` / `_index.htm`. */
const MAX_META_ENTRY = 16 * 1024 * 1024;

/** A parsed HTTP request or response (headers preserved, body as bytes). */
export class HttpMessage {
  startLine: string;
  headers: [string, string][];
  body: Buffer;
  rawSize: number;

  // request fields
  method: string | null = null;
  url: string | null = null;
  httpVersion: string | null = null;
  // response fields
  statusCode: number | null = null;
  reason: string | null = null;

  constructor(startLine: string, headers: [string, string][], body: Buffer, rawSize: number) {
    this.startLine = startLine;
    this.headers = headers;
    this.body = body;
    this.rawSize = rawSize;
    classify(this);
  }

  /** First header value for `name` (case-insensitive). */
  header(name: string): string | null {
    const want = name.toLowerCase();
    for (const [k, v] of this.headers) {
      if (k.toLowerCase() === want) return v;
    }
    return null;
  }

  headerAll(name: string): string[] {
    const want = name.toLowerCase();
    return this.headers.filter(([k]) => k.toLowerCase() === want).map(([, v]) => v);
  }

  get contentEncoding(): string | null {
    return this.header('Content-Encoding');
  }

  get contentType(): string | null {
    const ct = this.header('Content-Type');
    return ct ? ct.split(';')[0]!.trim() : null;
  }

  /** Approximate on-the-wire size: headers + body. */
  size(): number {
    let total = Buffer.byteLength(this.startLine, 'latin1');
    for (const [k, v] of this.headers) {
      total += Buffer.byteLength(k, 'latin1') + Buffer.byteLength(v, 'latin1') + 4;
    }
    return total + 4 + this.body.length;
  }
}

export class Session {
  index: number;
  request: HttpMessage | null = null;
  response: HttpMessage | null = null;
  /** The `_s` file existed but was empty (connection closed). */
  responseEmpty = false;
  timers: Record<string, string> = {};
  flags: Record<string, string> = {};
  comments = '';
  hasWs = false;
  /** `rel`: seconds since Fiddler start (legacy). `abs`: ISO-8601 (newer Fiddler). */
  timerMode: 'rel' | 'abs' = 'rel';

  constructor(index: number) {
    this.index = index;
  }

  get method(): string | null {
    return this.request?.method ?? null;
  }

  get url(): string | null {
    return this.request?.url ?? null;
  }

  /** Host[:port] of the request target. */
  get host(): string | null {
    const url = this.url;
    if (!url) return null;
    if (url.includes('://')) return splitUrl(url).netloc || null;
    // CONNECT-style "host:port" with no scheme
    if (!url.includes('/') && url.trim() !== '') return url.trim();
    return null;
  }

  get statusCode(): number | null {
    return this.response?.statusCode ?? null;
  }

  get contentType(): string | null {
    return this.response?.contentType ?? null;
  }

  get bodySize(): number {
    let total = 0;
    if (this.request) total += this.request.body.length;
    if (this.response) total += this.response.body.length;
    return total;
  }

  get wireSize(): number {
    let total = 0;
    if (this.request) total += this.request.size();
    if (this.response) total += this.response.size();
    return total;
  }

  /** Process info flag like `chrome:1234`. */
  get process(): string | null {
    return this.flags['x-ProcessInfo'] ?? null;
  }

  get scheme(): string | null {
    const url = this.url;
    if (!url) return null;
    return splitUrl(url).scheme || null;
  }

  get isTls(): boolean {
    const scheme = (this.scheme ?? '').toLowerCase();
    return scheme === 'https' || scheme === 'wss';
  }

  /** `float(v)` semantics: garbage or empty yields null, not NaN. */
  private timerFloat(name: string): number | null {
    const v = this.timers[name];
    if (v === undefined) return null;
    const trimmed = v.trim();
    if (trimmed === '') return null;
    const n = Number(trimmed);
    return Number.isNaN(n) ? null : n;
  }

  private timerEpoch(name: string): number | null {
    return parseIsoTimestamp(this.timers[name] ?? '');
  }

  /** Single-duration timer in `abs` mode: plain integer milliseconds. */
  private timerPlainMs(name: string): number | null {
    return this.timerFloat(name);
  }

  private durationFrom(endName: string, startName: string): number | null {
    if (this.timerMode === 'abs') {
      const end = this.timerEpoch(endName);
      const start = this.timerEpoch(startName);
      if (end !== null && start !== null) return Math.max(0, (end - start) * 1000);
      return null;
    }
    const end = this.timerFloat(endName);
    const start = this.timerFloat(startName);
    if (end !== null && start !== null) return Math.max(0, (end - start) * 1000);
    return null;
  }

  /** Total session time in ms (same definition as Fiddler's TOTAL). */
  get durationMs(): number | null {
    const d = this.durationFrom('ClientDoneResponse', 'ClientBeginRequest');
    if (d !== null) return d;
    return this.durationFrom('ServerDoneResponse', 'FiddlerBeginRequest');
  }

  get dnsMs(): number | null {
    if (this.timerMode === 'abs') return this.timerPlainMs('DNSTime');
    const v = this.timerFloat('DNSTime');
    return v !== null ? v * 1000 : null;
  }

  get connectMs(): number | null {
    if (this.timerMode === 'abs') return this.timerPlainMs('TCPConnectTime');
    const v = this.timerFloat('TCPConnectTime');
    return v !== null ? v * 1000 : null;
  }

  get tlsMs(): number | null {
    if (this.timerMode === 'abs') return this.timerPlainMs('HTTPSHandshakeTime');
    const v = this.timerFloat('HTTPSHandshakeTime');
    return v !== null ? v * 1000 : null;
  }

  summary(): Record<string, unknown> {
    const round = (v: number | null) => (v === null ? null : round3(v));
    return {
      index: this.index,
      method: this.method,
      url: this.url,
      host: this.host,
      status: this.statusCode,
      http_version: this.request?.httpVersion ?? null,
      scheme: this.scheme,
      content_type: this.contentType,
      body_size: this.bodySize,
      wire_size: this.wireSize,
      duration_ms: round(this.durationMs),
      dns_ms: round(this.dnsMs),
      connect_ms: round(this.connectMs),
      tls_ms: round(this.tlsMs),
      process: this.process,
      comments: this.comments,
      has_response: this.response !== null,
      response_empty: this.responseEmpty,
      has_websocket: this.hasWs,
    };
  }
}

function round3(value: number): number {
  // Python's round() is half-to-even; see text.roundTo for why that matters.
  const factor = 1000;
  const scaled = value * factor;
  const floored = Math.floor(scaled);
  const rest = scaled - floored;
  let rounded: number;
  if (rest > 0.5) rounded = floored + 1;
  else if (rest < 0.5) rounded = floored;
  else rounded = floored % 2 === 0 ? floored : floored + 1;
  return rounded / factor;
}

export class SazArchive {
  path: string;
  sessions: Session[] = [];
  warnings: string[] = [];

  constructor(path: string) {
    this.path = path;
  }

  byIndex(index: number): Session | null {
    return this.sessions.find((s) => s.index === index) ?? null;
  }
}

// ---------------------------------------------------------------------------
// low-level parsers
// ---------------------------------------------------------------------------

/**
 * Decode a header block line: UTF-8 first (preserves non-ASCII URLs), latin-1
 * as a lossy fallback.
 */
function decodeText(data: Buffer): string {
  const asUtf8 = tryDecode(data, 'utf-8');
  if (asUtf8 !== null) return asUtf8;
  // latin-1 with the 'replace' handler cannot fail: every byte maps to a char.
  let out = '';
  for (let i = 0; i < data.length; i += 1) out += String.fromCharCode(data[i]!);
  return out;
}

/** Empty (or BOM-only) response file = connection closed. */
function isEmptyResponse(raw: Buffer): boolean {
  const skip = new Set([0xef, 0xbb, 0xbf, 0x0d, 0x0a, 0x20, 0x09, 0x00]);
  for (const byte of raw) {
    if (!skip.has(byte)) return false;
  }
  return true;
}

function splitBuffer(buf: Buffer, sep: Buffer): Buffer[] {
  const out: Buffer[] = [];
  let start = 0;
  for (;;) {
    const at = buf.indexOf(sep, start);
    if (at === -1) {
      out.push(buf.subarray(start));
      break;
    }
    out.push(buf.subarray(start, at));
    start = at + sep.length;
  }
  return out;
}

/** Parse a raw request/response file (`<N>_c.txt` / `<N>_s.txt`). */
export function parseMessage(rawInput: Buffer): HttpMessage {
  let raw = rawInput;
  if (raw.subarray(0, 3).equals(BOM)) raw = raw.subarray(3);

  let sepIndex = raw.indexOf(HEADER_SEP);
  let head: Buffer;
  let body: Buffer;
  let lines: Buffer[];
  if (sepIndex !== -1) {
    head = raw.subarray(0, sepIndex);
    body = raw.subarray(sepIndex + HEADER_SEP.length);
    lines = splitBuffer(head, CRLF);
  } else {
    // tolerate LF-only archives produced by third-party exporters
    sepIndex = raw.indexOf(LF_LF);
    head = sepIndex === -1 ? raw : raw.subarray(0, sepIndex);
    body = sepIndex === -1 ? Buffer.alloc(0) : raw.subarray(sepIndex + LF_LF.length);
    lines = splitBuffer(head, LF);
  }

  const startLine = lines.length > 0 ? decodeText(lines[0]!).trim() : '';
  const headers: [string, string][] = [];
  for (const ln of lines.slice(1)) {
    if (ln.length === 0) continue;
    const colon = ln.indexOf(0x3a); // ':'
    if (colon !== -1) {
      headers.push([decodeText(ln.subarray(0, colon)).trim(), decodeText(ln.subarray(colon + 1)).trim()]);
    } else {
      headers.push([decodeText(ln).trim(), '']);
    }
  }
  return new HttpMessage(startLine, headers, body, raw.length);
}

/** Fill method/url/status fields from the start line. */
function classify(msg: HttpMessage): void {
  const line = msg.startLine;
  if (line.startsWith('HTTP/')) {
    const m = STATUS_LINE_RE.exec(line);
    if (m) {
      msg.httpVersion = m[1]!;
      msg.statusCode = Number(m[2]!);
      msg.reason = (m[3] ?? '').trim() || null;
    }
  } else {
    const m = REQUEST_LINE_RE.exec(line);
    if (m) {
      msg.method = m[1]!;
      msg.url = m[2]!;
      msg.httpVersion = m[3]!;
    }
  }
}

// ---------------------------------------------------------------------------
// archive loading
// ---------------------------------------------------------------------------

/** Parse a `.saz` file into a {@link SazArchive}. */
export async function loadArchive(path: string): Promise<SazArchive> {
  const archive = new SazArchive(path);
  const sessions = new Map<number, Session>();
  let indexComments = new Map<number, string>();

  const zip = await ZipArchive.open(path);
  try {
    const entries: ZipEntryInfo[] = await zip.entries();
    for (const info of entries) {
      const name = info.name;
      const lname = name.replaceAll('\\', '/');
      if (lname.endsWith('/')) continue; // zip directory placeholder entry

      let m = RAW_RE.exec(lname);
      if (m) {
        const idx = Number(m[1]);
        const sess = ensureSession(sessions, idx);
        const raw = await readEntry(zip, info, MAX_ZIP_ENTRY, archive.warnings);
        if (raw === null) continue;
        const direction = m[2]!.toLowerCase();
        try {
          const msg = parseMessage(raw);
          if (direction === 'c') {
            sess.request = msg;
          } else {
            if (isEmptyResponse(raw)) {
              sess.responseEmpty = true;
            } else {
              sess.response = msg;
            }
          }
        } catch (exc) {
          archive.warnings.push(`${name}: failed to parse: ${errorMessage(exc)}`);
        }
        continue;
      }

      m = META_RE.exec(lname);
      if (m) {
        const idx = Number(m[1]);
        const sess = ensureSession(sessions, idx);
        let raw: Buffer | null;
        try {
          raw = await readEntry(zip, info, MAX_META_ENTRY, archive.warnings);
        } catch (exc) {
          archive.warnings.push(`${name}: failed to parse metadata: ${errorMessage(exc)}`);
          continue;
        }
        if (raw === null) continue;
        try {
          const meta = parseMeta(raw);
          sess.timers = meta.timers;
          sess.flags = meta.flags;
          sess.timerMode = meta.timerMode;
        } catch (exc) {
          archive.warnings.push(`${name}: failed to parse metadata: ${errorMessage(exc)}`);
        }
        continue;
      }

      m = WS_RE.exec(lname);
      if (m) {
        ensureSession(sessions, Number(m[1])).hasWs = true;
        continue;
      }

      if (lname.toLowerCase() === '_index.htm') {
        const raw = await readEntry(zip, info, MAX_META_ENTRY, archive.warnings);
        if (raw !== null) {
          try {
            indexComments = parseIndexHtml(raw);
          } catch (exc) {
            archive.warnings.push(`_index.htm: ${errorMessage(exc)}`);
          }
        }
        continue;
      }

      if (lname.toLowerCase().startsWith('raw/')) {
        archive.warnings.push(`${name}: unrecognized raw entry (older SAZ format?)`);
      }
    }
  } finally {
    zip.close();
  }

  if (sessions.size === 0) {
    throw new Error(
      `No sessions found in ${JSON.stringify(path)}: not a valid SAZ archive (missing raw/*.txt entries).`,
    );
  }

  const list = [...sessions.values()];
  for (const sess of list) {
    const comment = indexComments.get(sess.index);
    if (comment !== undefined) sess.comments = comment;
  }
  list.sort((a, b) => a.index - b.index);
  archive.sessions = list;
  return archive;
}

function ensureSession(sessions: Map<number, Session>, index: number): Session {
  let sess = sessions.get(index);
  if (!sess) {
    sess = new Session(index);
    sessions.set(index, sess);
  }
  return sess;
}

/** Read one zip entry guarded by a size cap; returns null (with warning) on failure. */
async function readEntry(
  zip: ZipArchive,
  info: ZipEntryInfo,
  limit: number,
  warnings: string[],
): Promise<Buffer | null> {
  try {
    if (info.uncompressedSize > limit) {
      warnings.push(`${info.name}: entry too large (${info.uncompressedSize} bytes), skipped`);
      return null;
    }
    return await zip.read(info.entry);
  } catch (exc) {
    warnings.push(`${info.name}: cannot read entry: ${errorMessage(exc)}`);
    return null;
  }
}

function errorMessage(exc: unknown): string {
  if (exc instanceof Error) return exc.message;
  return String(exc);
}
