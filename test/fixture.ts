/**
 * Synthetic SAZ fixtures, equivalent to `tests/test_analysis.py::build_saz`.
 *
 * The archive is written with `fflate` on purpose: the production reader uses
 * `yauzl`, so a second, independent zip implementation exercises the parser
 * rather than a shared assumption about the container format.
 */

import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';

import { zipSync } from 'fflate';

const req1 = Buffer.from(
  'GET http://api.example.com/v1/users?token=abc123secret HTTP/1.1\r\n' +
    'Host: api.example.com\r\n' +
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature\r\n' +
    'User-Agent: test-agent\r\n' +
    'Accept: application/json\r\n' +
    '\r\n',
  'utf8',
);
const body1 = gzipSync(Buffer.from('{"items": [{"id": 1}, {"id": 2}]}', 'utf8'));
const resp1 = Buffer.concat([
  Buffer.from(
    'HTTP/1.1 200 OK\r\n' +
      'Content-Type: application/json\r\n' +
      'Content-Encoding: gzip\r\n' +
      'Set-Cookie: session=xyz; Path=/\r\n' +
      '\r\n',
    'utf8',
  ),
  body1,
]);
const meta1 = Buffer.from(
  '<?xml version="1.0" encoding="utf-8"?>\n' +
    '<Session><SessionTimers ClientConnected="10.0" ClientBeginRequest="10.1" ' +
    'GotRequestHeaders="10.2" ClientDoneRequest="10.3" GatewayTime="0" ' +
    'DNSTime="0.02" TCPConnectTime="0.05" HTTPSHandshakeTime="0.08" ' +
    'ServerConnected="10.25" FiddlerBeginRequest="10.3" ServerGotRequest="10.31" ' +
    'ServerBeginResponse="10.45" GotResponseHeaders="10.5" ServerDoneResponse="10.52" ' +
    'ClientBeginResponse="10.5" ClientDoneResponse="10.6"/>' +
    '<SessionFlags><SessionFlag N="x-ProcessInfo" V="chrome:1234"/></SessionFlags>' +
    '</Session>',
  'utf8',
);

// session 2: POST with empty response (connection closed)
const req2 = Buffer.from(
  'POST http://login.example.com/auth HTTP/1.1\r\n' +
    'Host: login.example.com\r\n' +
    'Content-Type: application/x-www-form-urlencoded\r\n' +
    'Content-Length: 32\r\n' +
    '\r\n' +
    'username=bob&password=hunter2secret',
  'utf8',
);
const meta2 = Buffer.from(
  '<?xml version="1.0"?>\n' +
    '<Session><SessionTimers ClientConnected="20.0" ClientBeginRequest="20.05" ' +
    'ClientDoneResponse="20.09"/></Session>',
  'utf8',
);

// session 3: BOM + Chinese URL, 404 response with cleartext cookies
const req3 = Buffer.concat([
  Buffer.from([0xef, 0xbb, 0xbf]),
  Buffer.from(
    'GET http://old.example.com/\u6587\u6863 HTTP/1.1\r\n' +
      'Host: old.example.com\r\n' +
      'Cookie: session=abc\r\n' +
      '\r\n',
    'utf8',
  ),
]);
const resp3 = Buffer.from(
  'HTTP/1.1 404 Not Found\r\n' +
    'Content-Type: text/html\r\n' +
    'Set-Cookie: lang=zh; Path=/\r\n' +
    '\r\n' +
    '<html>404</html>',
  'utf8',
);
const meta3 = Buffer.from(
  '<Session><SessionTimers ClientConnected="30.0" ClientBeginRequest="30.02" ' +
    'ServerDoneResponse="30.08" FiddlerBeginRequest="30.02" ClientDoneResponse="30.1"/>' +
    '<SessionFlags><SessionFlag N="x-ProcessInfo" V="firefox:99"/></SessionFlags>' +
    '</Session>',
  'utf8',
);

const ws1 = Buffer.from('some websocket frames (not parsed)', 'utf8');

const indexHtml = Buffer.from(
  '<html><head><title>Fiddler Session List</title></head><body>' +
    '<table><tr><th>#</th><th>Result</th><th>Protocol</th><th>Host</th><th>URL</th>' +
    '<th>Body</th><th>Caching</th><th>Content-Type</th><th>Process</th>' +
    '<th>Comments</th><th>Custom</th></tr>' +
    '<tr><td><a href="raw/1_c.txt">1</a></td><td>200</td><td>HTTP</td><td>api.example.com</td>' +
    '<td>/v1/users</td><td>29</td><td>no-cache</td><td>application/json</td>' +
    '<td>chrome:1234</td><td>hello world</td><td></td></tr>' +
    '<tr><td><a href="raw/2_c.txt">2</a></td><td></td><td>HTTP</td><td>login.example.com</td>' +
    '<td>/auth</td><td>32</td><td></td><td></td><td>unknown</td><td></td><td></td></tr>' +
    '</table></body></html>',
  'utf8',
);

export const DEFAULT_FILES: Record<string, Buffer> = {
  'raw/1_c.txt': req1,
  'raw/1_s.txt': resp1,
  'raw/1_m.xml': meta1,
  'raw/1_w.txt': ws1,
  'raw/2_c.txt': req2,
  'raw/2_s.txt': Buffer.alloc(0),
  'raw/2_m.xml': meta2,
  'raw/3_c.txt': req3,
  'raw/3_s.txt': resp3,
  'raw/3_m.xml': meta3,
  '_index.htm': indexHtml,
};

/** Write a zip archive with the given entries; returns the path. */
export function writeSaz(filePath: string, files: Record<string, Buffer>): string {
  const entries: Record<string, Uint8Array> = {};
  // fflate compresses on its own (deflate level 6, like ZIP_DEFLATED in the
  // Python fixture); pre-compressing here would double-encode the payloads.
  for (const [name, data] of Object.entries(files)) entries[name] = data;
  const zipped = zipSync(entries, { level: 6 });
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, Buffer.from(zipped));
  return filePath;
}

/** The 3-session reference archive. */
export function buildSaz(filePath: string): string {
  return writeSaz(filePath, DEFAULT_FILES);
}

let scratchDir: string | null = null;

/** A fresh path inside a per-process scratch directory. */
export function scratchFile(name: string): string {
  if (!scratchDir) {
    scratchDir = mkdtempSync(path.join(os.tmpdir(), 'fiddler-mcp-'));
  }
  return path.join(scratchDir, name);
}

export function scratchArchive(name = 'sample.saz'): string {
  return buildSaz(scratchFile(name));
}
