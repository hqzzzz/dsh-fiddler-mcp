/**
 * Byte, charset, URL and timestamp helpers.
 *
 * Every helper here mirrors a specific CPython behaviour that the analysis
 * code relies on. The deviations that would be silently introduced by naïve
 * JavaScript are called out inline, because they change parse results.
 */

/** UTF-8 byte order mark. */
export const BOM = Buffer.from([0xef, 0xbb, 0xbf]);

/**
 * ISO-8859-1 decode.
 *
 * `buf.toString('latin1')` and `new TextDecoder('latin1')` both map 0x80-0x9F
 * through windows-1252 (the WHATWG "latin1" label is an alias for cp1252),
 * while Python's `latin-1` codec maps every byte to the same code point.
 * Headers and bodies decoded through the latin-1 fallback therefore differ, so
 * the 1:1 mapping is implemented explicitly.
 */
export function decodeLatin1(buf: Buffer): string {
  let out = '';
  const chunk = 4096;
  for (let i = 0; i < buf.length; i += chunk) {
    out += String.fromCharCode(...buf.subarray(i, i + chunk));
  }
  return out;
}

/** Python's `utf-16` codec: BOM sniffing, little-endian when no BOM is present. */
function decodeUtf16(buf: Buffer): string | null {
  let offset = 0;
  let littleEndian = true;
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    littleEndian = true;
    offset = 2;
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    littleEndian = false;
    offset = 2;
  }
  const body = buf.subarray(offset);
  if (body.length % 2 !== 0) return null; // UnicodeDecodeError: truncated data
  try {
    // ignoreBOM keeps any embedded mark; the leading one was already consumed.
    return new TextDecoder(littleEndian ? 'utf-16le' : 'utf-16be', {
      fatal: true,
      ignoreBOM: true,
    }).decode(body);
  } catch {
    return null;
  }
}

/**
 * Strict charset decode: returns `null` instead of throwing when the bytes are
 * not representable, mirroring the `(UnicodeDecodeError, LookupError)` pair the
 * Python code catches to move on to the next candidate.
 *
 * Node's `Buffer.toString('utf8')` never fails (it substitutes U+FFFD), which
 * would make the utf-8 candidate always "succeed" and hide latin-1 payloads.
 */
export function tryDecode(buf: Buffer, label: string): string | null {
  const name = label.trim().toLowerCase();
  if (name === 'latin-1' || name === 'latin1' || name === 'iso-8859-1' || name === 'iso8859-1') {
    return decodeLatin1(buf);
  }
  if (name === 'utf-16' || name === 'utf16' || name === 'u16') return decodeUtf16(buf);
  try {
    return new TextDecoder(name, { fatal: true, ignoreBOM: true }).decode(buf);
  } catch {
    return null; // unsupported label (LookupError) or invalid bytes (UnicodeDecodeError)
  }
}

/** Number of code points, matching Python's `len(str)` rather than UTF-16 units. */
export function charLength(text: string): number {
  let n = 0;
  for (const _ of text) n += 1;
  return n;
}

/** Truncate to `max` code points. */
export function sliceChars(text: string, max: number): string {
  if (max <= 0) return '';
  let units = 0;
  let points = 0;
  for (const ch of text) {
    if (points >= max) break;
    units += ch.length;
    points += 1;
  }
  return text.slice(0, units);
}

/**
 * Round half to even, like Python's builtin `round`.
 *
 * `Math.round` is half-up, so `.5` cases differ; statistics would drift by one
 * millithousandth between the two implementations.
 */
export function roundTo(value: number, digits = 3): number {
  if (!Number.isFinite(value)) return value;
  const factor = 10 ** digits;
  const scaled = value * factor;
  const floored = Math.floor(scaled);
  const rest = scaled - floored;
  let rounded: number;
  if (rest > 0.5) rounded = floored + 1;
  else if (rest < 0.5) rounded = floored;
  else rounded = floored % 2 === 0 ? floored : floored + 1;
  // Undo float noise introduced by scaling, e.g. 0.1 * 1000.
  const out = rounded / factor;
  return Object.is(out, -0) ? 0 : out;
}

const ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:?\d{2})?$/;

const ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/**
 * Parse an ISO-8601 timestamp into epoch **seconds** with sub-millisecond
 * precision, or `null` for empty, malformed, or .NET `DateTime.MinValue`
 * values (year <= 1) that newer Fiddler writes for phases that never ran.
 *
 * `Date.parse` would work but truncates to whole milliseconds and accepts
 * out-of-range components; Fiddler writes 100 ns digits, so the fraction is
 * carried as a float and the calendar fields are validated.
 *
 * A timestamp without an offset is read as **local** time, matching Python's
 * naive `datetime.timestamp()`.
 */
export function parseIsoTimestamp(value: string | null | undefined): number | null {
  // The Python reference requires a "T" separator before trying to parse.
  if (!value || !value.includes('T')) return null;
  const m = ISO_RE.exec(value.trim());
  if (!m) {
    // A date-only value has no "T", so it cannot reach here; nothing to do.
    return null;
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fraction = m[7];
  const zone = m[8];
  if (year <= 1) return null;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  // Reject 2026-02-30 style dates by round-tripping through the calendar.
  const utc = Date.UTC(year, month - 1, day, hour, minute, second);
  const probe = new Date(utc);
  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== month - 1 ||
    probe.getUTCDate() !== day
  ) {
    return null;
  }

  const fracSeconds = fraction ? Number(`0.${fraction}`) : 0;

  if (!zone) {
    // Naive: interpret in the machine's local zone, DST included.
    const local = new Date(year, month - 1, day, hour, minute, second);
    if (Number.isNaN(local.getTime())) return null;
    return local.getTime() / 1000 + fracSeconds;
  }

  let offsetMs = 0;
  if (zone !== 'Z' && zone !== 'z') {
    const sign = zone[0] === '-' ? -1 : 1;
    const digits = zone.slice(1).replace(':', '');
    const oh = Number(digits.slice(0, 2));
    const om = digits.length > 2 ? Number(digits.slice(-2)) : 0;
    if (!Number.isFinite(oh) || !Number.isFinite(om)) return null;
    offsetMs = sign * (oh * 3600 + om * 60) * 1000;
  }
  return (utc - offsetMs) / 1000 + fracSeconds;
}

/** Convenience for callers that only have a date-only string. */
export function parseIsoDateOnly(value: string): number | null {
  const m = ISO_DATE_ONLY_RE.exec(value.trim());
  if (!m) return null;
  return parseIsoTimestamp(`${m[0]}T00:00:00`);
}

export interface SplitUrl {
  scheme: string;
  netloc: string;
  path: string;
  query: string;
  fragment: string;
}

const SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;

/**
 * `urllib.parse.urlsplit` semantics, not the WHATWG URL parser.
 *
 * The distinction matters twice here: Fiddler writes CONNECT-style targets
 * (`host:port`, which WHATWG rejects) and absolute-form request lines, and the
 * WHATWG parser percent-normalises components on the way out, which would
 * change `redactUrl()` output.
 */
export function splitUrl(url: string): SplitUrl {
  // CPython strips ASCII whitespace and control bytes before parsing.
  let work = url.replace(/[\x00\r\n\t]/g, '').trim();

  let fragment = '';
  const hash = work.indexOf('#');
  if (hash >= 0) {
    fragment = work.slice(hash + 1);
    work = work.slice(0, hash);
  }
  let query = '';
  const qmark = work.indexOf('?');
  if (qmark >= 0) {
    query = work.slice(qmark + 1);
    work = work.slice(0, qmark);
  }

  let scheme = '';
  const colon = work.indexOf(':');
  if (colon > 0 && SCHEME_RE.test(work)) {
    const candidate = work.slice(0, colon);
    // urlsplit refuses a "scheme" whose remainder starts with a digit-only
    // path segment that looks like a port only when the scheme chars are valid;
    // the regex above already enforces the character class.
    scheme = candidate.toLowerCase();
    work = work.slice(colon + 1);
  }

  let netloc = '';
  if (work.startsWith('//')) {
    // Search after the leading "//": scanning from index 0 would match the
    // slash itself and leave the netloc inside the path.
    const rel = work.slice(2).search(/[/?#]/);
    if (rel === -1) {
      netloc = work.slice(2);
      work = '';
    } else {
      const at = rel + 2;
      netloc = work.slice(2, at);
      work = work.slice(at);
    }
  }
  return { scheme, netloc, path: work, query, fragment };
}

/** `urllib.parse.urlunparse` for the subset `redactUrl` rebuilds. */
export function unsplitUrl(parts: SplitUrl): string {
  let out = '';
  if (parts.scheme) out += `${parts.scheme}:`;
  if (parts.netloc || (parts.scheme && parts.path.startsWith('//'))) out += `//${parts.netloc}`;
  out += parts.path;
  if (parts.query) out += `?${parts.query}`;
  if (parts.fragment) out += `#${parts.fragment}`;
  return out;
}

/**
 * Strict `int(text, 16)` for HTTP chunk-size lines.
 *
 * `parseInt('1a', 16)` returns 1 instead of failing, so a body that merely
 * starts with hex-ish text would be mistaken for a chunked stream and mangled.
 * Python accepts an optional sign and an optional `0x` prefix and rejects
 * anything else; that is what this implements.
 */
export function parseHexStrict(text: string): number | null {
  const trimmed = text.trim();
  if (trimmed === '') return null;
  const sign = trimmed[0] === '-' ? -1 : 1;
  const body = /^[+-]/.test(trimmed) ? trimmed.slice(1) : trimmed;
  if (!/^(?:0[xX])?[0-9a-fA-F]+$/.test(body)) return null;
  const value = parseInt(body, 16);
  return Number.isNaN(value) ? null : sign * value;
}
