# Porting notes: Python → TypeScript

The port keeps tool names, argument names, result shapes and heuristics identical to
[hqzzzz/fiddler-mcp](https://github.com/hqzzzz/fiddler-mcp) so existing prompts keep working.
This file records where a naïve translation would have changed results, and the few places the
behaviour is deliberately different.

## Equivalence traps handled explicitly

| Concern | Python reference | What naïve JS would do | Implementation |
| --- | --- | --- | --- |
| Header/url decode | `bytes.decode('utf-8')` strict, latin-1 fallback | `Buffer.toString('utf8')` never fails, silently substituting U+FFFD, so the latin-1 fallback would be unreachable | `tryDecode()` uses `TextDecoder(..., {fatal:true})` and returns `null` to move to the next candidate (`src/text.ts`) |
| `latin-1` | true ISO-8859-1, byte ⇄ code point 1:1 | WHATWG maps the `latin1` label to windows-1252, changing bytes 0x80–0x9F | `decodeLatin1()` implements the 1:1 mapping |
| `utf-16` | BOM sniffing, little-endian when no BOM, consumes the BOM | `TextDecoder('utf-16')` is utf-16le only | `decodeUtf16()` sniffs both byte orders; candidate loops use `ignoreBOM` to match Python for utf-8 |
| `round(x, 3)` | banker's rounding (half to even) | `Math.round` is half-up | `roundTo()` / `round3()` round half to even |
| `int(text, 16)` | strict; `int('1a',16)` = 26, `int('1 a',16)` raises | `parseInt('1a',16)` = 1 — a body merely starting with hex-ish text would be mistaken for a chunked stream and mangled | `parseHexStrict()` validates before parsing, accepting an optional sign and `0x` prefix |
| `urlparse` / `urlunparse` | lenient split; accepts `host:port` CONNECT targets; components returned verbatim | WHATWG `URL` rejects `example.com:443` and percent-normalises components, changing `redactUrl()` output | `splitUrl()` / `unsplitUrl()` mirror `urlsplit` semantics |
| `re.sub` on the fragment | replaces **every** match | `String.replace(re, ...)` with a non-global regex replaces the first only | fragment redaction uses a global regex |
| ISO timestamps | `datetime.fromisoformat`, sub-millisecond precision retained | `Date.parse` truncates to milliseconds and accepts out-of-range fields | regex parse, calendar validation, fraction kept as a float; naive values read as local time |
| `Counter.most_common()` | ties broken by first-seen order | object key iteration | `Counter` keeps insertion order and sorts with the stable `Array#sort` |
| `None` fields in output | `json.dumps` writes `null` | `undefined` values disappear from `JSON.stringify` | every optional output field is `null`, never `undefined` |

## Deliberate differences

1. **Brotli is always available.** Node ships brotli in `zlib`, so the Python branch that returned
   `install 'brotli' to decode` no longer exists; `br` bodies decode like gzip.
2. **`url_regex` is ECMAScript syntax**, not Python `re` syntax. Named groups are
   `(?<name>…)` instead of `(?P<name>…)`. The tool description says so.
3. **Capped inflation is asynchronous.** `zlib.decompressobj(...).decompress(raw, max_len)` returns the
   partial output plus a truncated flag; Node's synchronous zlib throws `maxOutputLength` errors
   without handing back what it decoded. Body decoding therefore uses streams that stop at the 64 MB
   cap and keep the partial preview, which makes `bodyAsText`, `filter_sessions` and `security_scan`
   async. Observable output is unchanged.
4. **An unparsed status line no longer crashes.** When a `_s.txt` file exists but its status line is
   unrecognisable, Python's `session_stats` did `None // 100` and raised `TypeError`; the port skips
   the sample and keeps counting the response.
5. **ZIP validation differs slightly.** `zipfile` verifies CRC-32; `yauzl` verifies declared sizes
   (`validateEntrySizes`) but not CRC. A corrupt-but-sized entry may decode to garbage rather than
   raising; the surrounding defensive limits are unchanged.
6. **Numeric object keys.** `top_status_codes` is keyed by status code, and JavaScript re-orders
   integer-like keys numerically, so that one field loses its most-common-first ordering. Values are
   correct. (`top_hosts`, `top_paths` and the method/status-class distributions keep their ordering.)
7. **Single-threaded.** Python ran parsing and scanning in worker threads. The port does the work on
   the event loop; `open_archive` on a very large archive blocks that process for seconds. The
   archive cache (LRU, 8 entries) and its limits are unchanged.
8. **`deflate` tolerance order** is preserved (zlib-wrapped first, then raw), and lying
   `Content-Encoding` values still fall back to the raw bytes with no note.

## Not ported

- `__main__.py` (replaced by the `dsh-fiddler-mcp` bin and the `./server` export used by the bundle patch).
