import { describe, expect, it } from 'vitest';

import { filterSessions, securityScan, sessionStats, slowRequests } from '../src/analysis.js';
import { loadArchive } from '../src/saz.js';
import { scratchArchive } from './fixture.js';

const indexes = (result: { sessions?: unknown[] } | Record<string, unknown>): number[] =>
  ((result as { sessions?: Record<string, unknown>[] }).sessions ?? []).map((s) => s['index'] as number);

describe('session_stats', () => {
  it('aggregates the reference archive', async () => {
    const stats = sessionStats(await loadArchive(scratchArchive()));
    expect(stats['total_sessions']).toBe(3);
    expect(stats['with_response']).toBe(2);
    expect(stats['no_response']).toBe(1);
    expect(stats['method_distribution']).toEqual({ GET: 2, POST: 1 });
    expect(stats['status_class_distribution']).toEqual({ '2xx': 1, '4xx': 1 });
    expect(stats['errors_4xx_count']).toBe(1);
    expect(stats['top_hosts']).toEqual({
      'api.example.com': 1,
      'login.example.com': 1,
      'old.example.com': 1,
    });
    expect(stats['traffic_up_bytes']).toBeGreaterThan(0);
    const dur = stats['duration_ms'] as Record<string, number>;
    expect(dur['count']).toBe(3);
    expect(dur['max_ms']).toBeCloseTo(500.0, 3);
    expect(
      ((stats['slowest_sessions'] as Record<string, unknown>[])[0]!)['index'],
    ).toBe(1);
  });
});

describe('filter_sessions', () => {
  const cases: [string, Record<string, unknown>, number[]][] = [
    ['url_keyword', { urlKeyword: 'login' }, [2]],
    ['method', { method: 'GET' }, [1, 3]],
    ['status', { status: 404 }, [3]],
    ['only_errors', { onlyErrors: true }, [3]],
    ['min_ms', { minMs: 100.0 }, [1]],
    ['url_regex', { urlRegex: '/v\\d+/' }, [1]],
    ['req_body_keyword', { reqBodyKeyword: 'hunter2' }, [2]],
    ['with_response=false', { withResponse: false }, [2]],
    ['websocket', { websocket: true }, [1]],
  ];

  it.each(cases)('matches on %s', async (_label, options, expected) => {
    const result = await filterSessions(await loadArchive(scratchArchive()), options);
    expect(indexes(result)).toEqual(expected);
  });
});

describe('slow_requests', () => {
  it('ranks by duration and honours the threshold', async () => {
    const a = await loadArchive(scratchArchive());
    expect(indexes(slowRequests(a, 2, 0))).toEqual([1, 3]);
    expect(indexes(slowRequests(a, 10, 100))).toEqual([1]);
  });
});

describe('security_scan', () => {
  it('reports the expected findings', async () => {
    const result = await securityScan(await loadArchive(scratchArchive()));
    const findings = result['findings'] as Record<string, unknown>[];
    const summary = result['scan_summary'] as Record<string, number>;

    // s1: cleartext http + Authorization -> high
    expect(findings.some((f) => f['level'] === 'high' && f['session'] === 1)).toBe(true);
    // s1: token in URL query param -> medium
    expect(
      findings.filter((f) => f['session'] === 1).map((f) => f['kind']),
    ).toContain('credential in URL query parameter');
    // s3: Set-Cookie without Secure -> low
    expect(
      findings.some(
        (f) => f['level'] === 'low' && f['session'] === 3 && String(f['kind']).includes('Secure'),
      ),
    ).toBe(true);
    // s2: password in request body -> medium
    expect(findings.some((f) => f['session'] === 2 && f['where'] === 'request_body')).toBe(true);
    expect(summary['high']).toBeGreaterThanOrEqual(2);
  });

  it('is ordered high first', async () => {
    const result = await securityScan(await loadArchive(scratchArchive()));
    const findings = result['findings'] as Record<string, unknown>[];
    const rank = (level: unknown) => ({ high: 0, medium: 1, low: 2 })[level as string] ?? 9;
    for (let i = 1; i < findings.length; i += 1) {
      expect(rank(findings[i - 1]!['level'])).toBeLessThanOrEqual(rank(findings[i]!['level']));
    }
  });
});
