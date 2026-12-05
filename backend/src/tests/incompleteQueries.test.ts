import { describe, it, expect } from 'vitest';
import ScannerService, { parseIncompleteQueries } from '../services/scanner.service';
import { resolveQueriesForTarget } from '../services/queryPreferences.service';
import { ALL_QUERY_IDS } from '../utils/queryCatalog';

const DOMAIN = 'example.org';
const [codeQuery, otherCodeQuery] = resolveQueriesForTarget('code', new Set(ALL_QUERY_IDS), DOMAIN);
const rateLimited = { status: 403, message: 'try again in 191s - https://docs.github.com' };
const searchTimeout = { status: 408, message: 'Request timed out while fetching results.' };

const newScanner = () => new ScannerService('test-token') as any;

describe('parseIncompleteQueries', () => {
  it('reads stored details and drops anything malformed', () => {
    const raw = JSON.stringify([
      { id: 'a', label: 'A', target: 'code', reason: 'timeout' },
      { id: 'b', label: 'B', target: 'nowhere', reason: 'timeout' },
      { label: 'no id', target: 'code' },
      { id: 'c', label: 'C', target: 'issues' },
    ]);
    expect(parseIncompleteQueries(raw)).toEqual([
      { id: 'a', label: 'A', target: 'code', reason: 'timeout' },
      { id: 'c', label: 'C', target: 'issues', reason: 'error' },
    ]);
    expect(parseIncompleteQueries(null)).toEqual([]);
    expect(parseIncompleteQueries('not json')).toEqual([]);
    expect(parseIncompleteQueries('{"id":"a"}')).toEqual([]);
  });
});

describe('incomplete query tracking', () => {
  it('records which query was lost and why, and forgets it once it succeeds', () => {
    const scanner = newScanner();
    scanner.recordQueryOutcome('code', codeQuery, rateLimited, 'partial');
    scanner.recordQueryOutcome('code', otherCodeQuery, searchTimeout, 'failed');

    let counts = scanner.coverageCounts();
    expect(counts.incompleteQueries).toBe(2);
    expect(JSON.parse(counts.incompleteDetails)).toEqual([
      { id: codeQuery.id, label: codeQuery.label, target: 'code', reason: 'rate_limited' },
      { id: otherCodeQuery.id, label: otherCodeQuery.label, target: 'code', reason: 'timeout' },
    ]);

    scanner.recordQueryOutcome('code', codeQuery, undefined, 'ok');
    counts = scanner.coverageCounts();
    expect(counts.incompleteQueries).toBe(1);
    expect(JSON.parse(counts.incompleteDetails)[0].id).toBe(otherCodeQuery.id);

    scanner.recordQueryOutcome('code', otherCodeQuery, undefined, 'ok');
    expect(scanner.coverageCounts()).toMatchObject({ incompleteQueries: 0, incompleteDetails: null });
  });
});

describe('retrying incomplete queries', () => {
  const ctx = {
    scanId: 'scan-1',
    domain: DOMAIN,
    signal: new AbortController().signal,
    seenHashes: new Set<string>(),
    domainValidationRegex: /example\.org/i,
    processedBlobShas: new Set<string>(),
  };

  it('runs each query once more and keeps only those that fail again', async () => {
    const scanner = newScanner();
    scanner.recordQueryOutcome('code', codeQuery, rateLimited, 'partial');
    scanner.recordQueryOutcome('code', otherCodeQuery, searchTimeout, 'partial');

    const ran: string[] = [];
    scanner.runQueries = async (target: string, [q]: any[]) => {
      ran.push(q.id);
      if (q.id === codeQuery.id) {
        scanner.recordQueryOutcome(target, q, undefined, 'ok');
        return [{ id: 'finding-1' }];
      }
      scanner.recordQueryOutcome(target, q, rateLimited, 'partial');
      return [];
    };

    let saves = 0;
    const findings = await scanner.retryQueries(
      Array.from(scanner.coverage.incomplete.values()), ctx, { onDone: async () => { saves++; } }
    );

    expect(ran).toEqual([codeQuery.id, otherCodeQuery.id]);
    expect(findings).toEqual([{ id: 'finding-1' }]);
    expect(saves).toBe(2); // progress is saved after every query
    expect(Array.from(scanner.coverage.incomplete.keys())).toEqual([otherCodeQuery.id]);
    expect(scanner.coverage.incomplete.get(otherCodeQuery.id).reason).toBe('rate_limited');
  });

  it('stops when GitHub stays unreachable, keeping the rest listed', async () => {
    const scanner = newScanner();
    scanner.recordQueryOutcome('code', codeQuery, searchTimeout, 'failed');
    scanner.recordQueryOutcome('code', otherCodeQuery, searchTimeout, 'failed');

    const ran: string[] = [];
    scanner.runQueries = async (_t: string, [q]: any[]) => {
      ran.push(q.id);
      throw new Error('GITHUB_UNREACHABLE');
    };

    await expect(scanner.retryQueries(Array.from(scanner.coverage.incomplete.values()), ctx)).resolves.toEqual([]);
    expect(ran).toEqual([codeQuery.id]);
    expect(scanner.coverage.incomplete.size).toBe(2);
  });

  it('drops a query that no longer exists in the catalog', async () => {
    const scanner = newScanner();
    const gone = { id: 'code.removed.query', label: 'Removed', query: 'x' };
    scanner.recordQueryOutcome('code', gone, searchTimeout, 'failed');
    scanner.runQueries = async () => { throw new Error('should not run'); };

    await scanner.retryQueries(Array.from(scanner.coverage.incomplete.values()), ctx);
    expect(scanner.coverage.incomplete.size).toBe(0);
  });

  it('does not let two retries claim the same domain', () => {
    expect(ScannerService.claimRetry('scan-a', 'domain-1')).toBe(true);
    expect(ScannerService.claimRetry('scan-b', 'domain-1')).toBe(false);
    expect(ScannerService.claimRetry('scan-a', 'domain-2')).toBe(false);
    expect(ScannerService.isDomainRetrying('domain-1')).toBe(true);
    expect(ScannerService.isRetrying('scan-a')).toBe(true);
  });
});
