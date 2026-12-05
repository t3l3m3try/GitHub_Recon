import { describe, it, expect, vi, afterEach } from 'vitest';
import GitHubService, {
  isTransientGitHubError,
  getRateLimitWaitMs,
  classifyGitHubFailure,
  SCAN_CANCELLED,
} from '../services/github.service';

// What undici's fetch throws when the network is down or the socket died
// during sleep.
const networkError = (code: string) =>
  Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error(code), { code }) });

const jsonResponse = (status: number, body: any, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

// What the search API sends when its secondary limit is hit.
const secondaryRateLimit = (seconds: number) =>
  jsonResponse(403, { message: `try again in ${seconds}s - https://docs.github.com/rest/search/search#search-code` });

const blobResponse = (text: string) =>
  new Response(JSON.stringify({ sha: 'abc', encoding: 'base64', content: Buffer.from(text).toString('base64') }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });

// Lets the retry backoff (2s, 4s, 8s, 16s) elapse instantly.
const runWithFakeTimers = async <T>(fn: () => Promise<T>): Promise<T> => {
  const p = fn();
  p.catch(() => {}); // avoid an unhandled rejection before we await it
  for (let i = 0; i < 10; i++) await vi.advanceTimersByTimeAsync(20_000);
  return p;
};

describe('isTransientGitHubError', () => {
  it('treats network, timeout and 5xx failures as transient', () => {
    expect(isTransientGitHubError({ status: 500 })).toBe(true); // Octokit's wrapping of fetch failures
    expect(isTransientGitHubError({ status: 502 })).toBe(true);
    expect(isTransientGitHubError({ name: 'TimeoutError' })).toBe(true);
    expect(isTransientGitHubError({ name: 'AbortError' })).toBe(true);
    expect(isTransientGitHubError(networkError('ECONNRESET'))).toBe(true);
    expect(isTransientGitHubError({ code: 'ENOTFOUND' })).toBe(true);
    expect(isTransientGitHubError({ status: 408 })).toBe(true); // search timed out on GitHub's side
  });

  it('never retries a cancelled scan', () => {
    expect(isTransientGitHubError(new Error(SCAN_CANCELLED))).toBe(false);
  });

  it('does not treat rejections or rate limits as transient', () => {
    expect(isTransientGitHubError({ status: 401 })).toBe(false);
    expect(isTransientGitHubError({ status: 403 })).toBe(false);
    expect(isTransientGitHubError({ status: 404 })).toBe(false);
    expect(isTransientGitHubError({ status: 422 })).toBe(false);
    expect(isTransientGitHubError({ status: 429 })).toBe(false);
    expect(isTransientGitHubError(undefined)).toBe(false);
  });
});

describe('GitHubService transient retry', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('retries through a dropped connection and returns the content', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn()
      .mockRejectedValueOnce(networkError('ECONNRESET'))
      .mockRejectedValueOnce(networkError('ENOTFOUND'))
      .mockResolvedValueOnce(blobResponse('API_KEY=secret'));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    const content = await runWithFakeTimers(() => (service as any).getBlobContent('o', 'r', 'sha-retry-ok'));

    expect(content).toBe('API_KEY=secret');
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(service.failedFileFetches).toBe(0);
  });

  it('gives up after the retry budget, counts the file and does not report it as empty', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn().mockRejectedValue(networkError('ENETUNREACH'));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    await expect(
      runWithFakeTimers(() => (service as any).getBlobContent('o', 'r', 'sha-retry-fail'))
    ).rejects.toMatchObject({ status: 500 });

    expect(fetchMock).toHaveBeenCalledTimes(5); // 1 attempt + 4 retries
    expect(service.failedFileFetches).toBe(1);
  });

  it('does not retry a request GitHub rejected', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ message: 'Not Found' }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      })
    );
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    const content = await (service as any).getBlobContent('o', 'r', 'sha-404');

    expect(content).toBe(''); // unchanged behaviour for permanent errors
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(service.failedFileFetches).toBe(0);
  });
});

describe('getRateLimitWaitMs', () => {
  const now = 1_800_000_000_000;

  it('uses the wait GitHub names in the message', () => {
    // 191.67s asked + 1s margin
    expect(getRateLimitWaitMs({ status: 403, message: 'try again in 191.665991152s - https://docs' }, now))
      .toBeCloseTo(192_666, 0);
  });

  it('uses Retry-After and the primary quota reset', () => {
    expect(getRateLimitWaitMs({ status: 429, message: 'x', response: { headers: { 'retry-after': '30' } } }, now))
      .toBe(31_000);
    expect(getRateLimitWaitMs({
      status: 403,
      message: 'API rate limit exceeded',
      response: { headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(now / 1000 + 120) } },
    }, now)).toBe(121_000);
  });

  it('takes the longest of the waits GitHub gives', () => {
    expect(getRateLimitWaitMs({
      status: 403,
      message: 'try again in 5s',
      response: { headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(now / 1000 + 60) } },
    }, now)).toBe(61_000);
  });

  it('waits a default minute for a rate limit that names no time', () => {
    expect(getRateLimitWaitMs({ status: 403, message: 'You have exceeded a secondary rate limit' }, now)).toBe(61_000);
  });

  it('caps an absurd wait', () => {
    expect(getRateLimitWaitMs({ status: 403, message: 'try again in 999999s' }, now)).toBe(65 * 60_000);
  });

  it('does not treat refusals as rate limits', () => {
    expect(getRateLimitWaitMs({ status: 403, message: 'Repository access blocked' }, now)).toBeNull();
    expect(getRateLimitWaitMs({ status: 404, message: 'try again in 5s' }, now)).toBeNull();
    expect(getRateLimitWaitMs({ status: 500, message: 'oops' }, now)).toBeNull();
  });
});

describe('classifyGitHubFailure', () => {
  it('names the reason a query was lost', () => {
    expect(classifyGitHubFailure({ status: 403, message: 'try again in 6s' })).toBe('rate_limited');
    expect(classifyGitHubFailure({ status: 408, message: 'Request timed out while fetching results' })).toBe('timeout');
    expect(classifyGitHubFailure({ name: 'TimeoutError' })).toBe('timeout');
    expect(classifyGitHubFailure(networkError('ENOTFOUND'))).toBe('unreachable');
    expect(classifyGitHubFailure({ status: 503 })).toBe('unreachable');
    expect(classifyGitHubFailure(new TypeError("Cannot read properties of undefined (reading 'map')"))).toBe('error');
  });
});

describe('GitHubService rate limits and bad replies', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('waits as long as GitHub asks, then succeeds', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(secondaryRateLimit(100))
      .mockResolvedValueOnce(blobResponse('TOKEN=abc'));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    const pending = (service as any).getBlobContent('o', 'r', 'sha-rate-limited-once');
    pending.catch(() => {});

    await vi.advanceTimersByTimeAsync(60_000);
    expect(fetchMock).toHaveBeenCalledTimes(1); // still waiting: a minute is not enough
    await vi.advanceTimersByTimeAsync(45_000);

    await expect(pending).resolves.toBe('TOKEN=abc');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('counts a file still rate limited after every wait as skipped, not empty', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn().mockImplementation(async () => secondaryRateLimit(1));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    await expect(
      runWithFakeTimers(() => (service as any).getBlobContent('o', 'r', 'sha-rate-limited-always'))
    ).rejects.toMatchObject({ status: 403 });

    expect(fetchMock).toHaveBeenCalledTimes(9); // 1 attempt + 8 waits
    expect(service.failedFileFetches).toBe(1);
  });

  it('retries a search that timed out on GitHub\'s side', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(408, { message: 'Request timed out while fetching results. Please try again.' }))
      .mockResolvedValueOnce(jsonResponse(200, { total_count: 0, incomplete_results: false, items: [] }));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    const results = await runWithFakeTimers(() => service.searchCode('"example.org" token', { perPage: 100, page: 5 }));

    expect(results).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('retries a search reply that has no results array', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(200, { message: 'partial' }))
      .mockResolvedValueOnce(jsonResponse(200, { total_count: 0, incomplete_results: false, items: [] }));
    vi.stubGlobal('fetch', fetchMock);

    const service = new GitHubService('test-token');
    const results = await runWithFakeTimers(() => service.searchCode('"example.org" vpn key'));

    expect(results).toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('stops waiting when the scan is cancelled', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    const fetchMock = vi.fn().mockImplementation(async () => secondaryRateLimit(600));
    vi.stubGlobal('fetch', fetchMock);

    const controller = new AbortController();
    const service = new GitHubService('test-token');
    service.setAbortSignal(controller.signal);
    const pending = (service as any).getBlobContent('o', 'r', 'sha-cancelled');
    pending.catch(() => {});

    await vi.advanceTimersByTimeAsync(5_000);
    controller.abort();
    await vi.advanceTimersByTimeAsync(1_000); // far short of the 600s wait

    await expect(pending).rejects.toThrow(SCAN_CANCELLED);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(service.failedFileFetches).toBe(0);
  });
});
