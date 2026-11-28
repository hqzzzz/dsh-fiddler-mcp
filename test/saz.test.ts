import { writeFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { bodyAsText, filterSessions, redactUrl } from '../src/analysis.js';
import { HttpMessage, loadArchive } from '../src/saz.js';
import { scratchArchive, scratchFile, writeSaz } from './fixture.js';

async function archive() {
  return loadArchive(scratchArchive());
}

describe('SAZ parser', () => {
  it('parses request, response and metadata', async () => {
    const a = await archive();
    expect(a.sessions).toHaveLength(3);

    const s1 = a.byIndex(1)!;
    expect(s1.request!.method).toBe('GET');
    expect(s1.request!.url).toBe('http://api.example.com/v1/users?token=abc123secret');
    expect(s1.request!.header('Authorization')).toMatch(/^Bearer /);
    expect(s1.response!.statusCode).toBe(200);
    expect(s1.response!.reason).toBe('OK');
    expect(s1.response!.contentType).toBe('application/json');
    expect(s1.response!.contentEncoding).toBe('gzip');
    expect(s1.host).toBe('api.example.com');
    expect(s1.scheme).toBe('http');
    expect(s1.isTls).toBe(false);
    expect(s1.process).toBe('chrome:1234');
    expect(s1.durationMs).toBeCloseTo(500.0, 3); // 10.6 - 10.1 seconds
    expect(s1.dnsMs).toBeCloseTo(20.0, 3);
    expect(s1.connectMs).toBeCloseTo(50.0, 3);
    expect(s1.tlsMs).toBeCloseTo(80.0, 3);
    expect(s1.hasWs).toBe(true);
    expect(s1.comments).toBe('hello world');
  });

  it('marks an empty response session', async () => {
    const s2 = (await archive()).byIndex(2)!;
    expect(s2.request).not.toBeNull();
    expect(s2.response).toBeNull();
    expect(s2.responseEmpty).toBe(true);
    expect(s2.statusCode).toBeNull();
    expect(s2.durationMs).toBeCloseTo(40.0, 3);
  });

  it('strips the BOM and keeps a Unicode URL', async () => {
    const s3 = (await archive()).byIndex(3)!;
    expect(s3.request).not.toBeNull();
    expect(s3.request!.url).toBe('http://old.example.com/\u6587\u6863');
    expect(s3.request!.startLine.startsWith('GET')).toBe(true);
    expect(s3.statusCode).toBe(404);
    expect(s3.isTls).toBe(false);
    expect(s3.process).toBe('firefox:99');
  });

  it('decodes a gzip body', async () => {
    const s1 = (await archive()).byIndex(1)!;
    const view = await bodyAsText(s1.response);
    expect(view.binary).toBe(false);
    expect(view.note).toBe('gzip-decompressed');
    expect(view.text).toContain('"id": 1');
  });

  it('rejects an archive that is not a zip and one without sessions', async () => {
    const notZip = scratchFile('not_saz.zip');
    writeFileSync(notZip, Buffer.from('this is not a zip'));
    await expect(loadArchive(notZip)).rejects.toThrow();

    const emptyZip = scratchFile('no_sessions.saz');
    writeSaz(emptyZip, { 'readme.txt': Buffer.from('nothing here') });
    await expect(loadArchive(emptyZip)).rejects.toThrow(/No sessions found/);
  });

  it('tolerates LF-only archives from third-party exporters', async () => {
    const p = scratchFile('lf.saz');
    writeSaz(p, {
      'raw/1_c.txt': Buffer.from('GET http://lf.example.com/ HTTP/1.1\nHost: lf.example.com\n\n', 'utf8'),
      'raw/1_s.txt': Buffer.from('HTTP/1.1 200 OK\nContent-Type: text/plain\n\nok', 'utf8'),
      'raw/1_m.xml': Buffer.from(
        '<Session><SessionTimers ClientConnected="1" ClientBeginRequest="1.01" ClientDoneResponse="1.03"/></Session>',
        'utf8',
      ),
    });
    const s = (await loadArchive(p)).byIndex(1)!;
    expect(s.request!.method).toBe('GET');
    expect(s.response!.statusCode).toBe(200);
    expect(s.response!.body.toString('utf8')).toBe('ok');
    expect(s.durationMs).toBeCloseTo(20.0, 3);
  });

  it('treats a BOM-only response as empty', async () => {
    const p = scratchFile('bom.saz');
    writeSaz(p, {
      'raw/1_c.txt': Buffer.from('GET http://bom.example.com/ HTTP/1.1\r\nHost: bom.example.com\r\n\r\n', 'utf8'),
      'raw/1_s.txt': Buffer.from([0xef, 0xbb, 0xbf]),
      'raw/1_m.xml': Buffer.from('<Session/>', 'utf8'),
    });
    const s = (await loadArchive(p)).byIndex(1)!;
    expect(s.response).toBeNull();
    expect(s.responseEmpty).toBe(true);
  });

  it('survives a lying Content-Encoding', async () => {
    const msg = new HttpMessage(
      'HTTP/1.1 200 OK',
      [
        ['Content-Type', 'text/plain'],
        ['Content-Encoding', 'gzip'],
      ],
      Buffer.from('plain text body', 'utf8'),
      0,
    );
    const view = await bodyAsText(msg);
    expect(view.binary).toBe(false);
    expect(view.text).toContain('plain text body');
  });

  it('parses newer Fiddler absolute timestamps', async () => {
    const p = scratchFile('abs.saz');
    writeSaz(p, {
      'raw/1_c.txt': Buffer.from('GET http://abs.example.com/ HTTP/1.1\r\nHost: abs.example.com\r\n\r\n', 'utf8'),
      'raw/1_s.txt': Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n', 'utf8'),
      'raw/1_m.xml': Buffer.from(
        '<?xml version="1.0" encoding="utf-8"?>\n' +
          '<Session SID="1"><SessionTimers ClientConnected="2026-08-03T17:34:23.8735842+08:00" ' +
          'ClientBeginRequest="2026-08-03T17:34:23.8735842+08:00" ' +
          'GotRequestHeaders="2026-08-03T17:34:23.8735842+08:00" ' +
          'ClientDoneRequest="2026-08-03T17:34:23.8735842+08:00" ' +
          'GatewayTime="0" DNSTime="30" TCPConnectTime="0" HTTPSHandshakeTime="531" ' +
          'ServerConnected="2026-08-03T17:34:23.9065915+08:00" ' +
          'FiddlerBeginRequest="0001-01-01T00:00:00" ServerGotRequest="0001-01-01T00:00:00" ' +
          'ServerBeginResponse="0001-01-01T00:00:00" GotResponseHeaders="0001-01-01T00:00:00" ' +
          'ServerDoneResponse="0001-01-01T00:00:00" ' +
          'ClientBeginResponse="2026-08-03T17:34:24.4467969+08:00" ' +
          'ClientDoneResponse="2026-08-03T17:34:24.4467969+08:00"/>' +
          '<SessionFlags><SessionFlag N="x-hostip" V="18.210.140.86"/></SessionFlags></Session>',
        'utf8',
      ),
    });
    const s = (await loadArchive(p)).byIndex(1)!;
    expect(s.timerMode).toBe('abs');
    // ClientDoneResponse - ClientBeginRequest = 0.5732127 s
    expect(s.durationMs).toBeCloseTo(573.2, 1);
    expect(s.dnsMs).toBeCloseTo(30.0, 3);
    expect(s.connectMs).toBe(0);
    expect(s.tlsMs).toBeCloseTo(531.0, 3);
  });
});

describe('redactUrl', () => {
  it('masks sensitive query and fragment parameters only', () => {
    expect(redactUrl('http://a.com/x?token=abc123&id=5')).toBe('http://a.com/x?token=***&id=5');
    expect(redactUrl('http://a.com/x?q=1')).toBe('http://a.com/x?q=1');
    expect(redactUrl(null)).toBeNull();
    expect(redactUrl('example.com:443')).toBe('example.com:443');
    // OAuth implicit flow: credentials in the fragment must also be masked
    expect(redactUrl('http://a.com/cb#access_token=secretxyz&state=abc')).toBe(
      'http://a.com/cb#access_token=***&state=abc',
    );
  });
});

describe('filter validation', () => {
  it('rejects an over-long or invalid url_regex', async () => {
    const a = await archive();
    await expect(filterSessions(a, { urlRegex: 'a'.repeat(201) })).rejects.toThrow(/too long/);
    await expect(filterSessions(a, { urlRegex: '(' })).rejects.toThrow(/invalid url_regex/);
  });
});
