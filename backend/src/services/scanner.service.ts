import prisma from '../config/database';
import GitHubService, {
  isTransientGitHubError,
  classifyGitHubFailure,
  GitHubFailureReason,
  SCAN_CANCELLED,
} from './github.service';
import {
  SECRET_PATTERNS,
  getDomainPatterns,
  calculateEntropy,
  extractContext,
  createPreview,
  isFalsePositive
} from '../utils/patterns';
import { calculateCriticalityScore, scoreToCriticality, calculateFileCriticalityScore } from './scoring.service';
import {
  ResolvedQuery,
  getEnabledQueryIds,
  resolveQueriesForTarget
} from './queryPreferences.service';
import { logger } from '../utils/logger';
import { isValidCommitterEmail, cleanCommitterEmail } from '../utils/committerValidator';
import crypto from 'crypto';
import { recountScanTotals } from './scanTotals.service';
import { QueryTarget } from '../utils/queryCatalog';

/**
 * Scanner Service
 * Orchestrates the scanning process for a domain
 * Supports abort/cancel and real-time progress tracking with percentage
 *
 * Which queries run is entirely driven by the user's selection in the Queries
 * section — see utils/queryCatalog.ts and services/queryPreferences.service.ts.
 * A target whose queries are all disabled is skipped outright.
 */

interface ExtractedSecret {
  type: string;
  content: string;
  matchIndex: number;
}

// Global registry of active scans for cancellation
const activeScans = new Map<string, AbortController>();

// Completed scans whose incomplete queries are being retried: scanId → domainId.
// A retry keeps the scan COMPLETED (its findings stay valid, and a server
// restart must not turn it into a FAILED scan), so this in-memory map is what
// says the domain is busy.
const retryingScans = new Map<string, string>();

/** currentPhase of a COMPLETED scan while its incomplete queries are retried. */
export const RETRYING_PHASE = 'RETRYING';

/**
 * A query that lost results because GitHub failed it after every retry.
 * Stored on the scan (Scan.incompleteDetails, as JSON) so the user can see
 * why, and so exactly these queries can be retried later.
 */
export interface IncompleteQuery {
  id: string;
  label: string;
  target: QueryTarget;
  reason: GitHubFailureReason;
}

const QUERY_TARGETS: QueryTarget[] = ['code', 'commits', 'issues'];
const TARGET_PREFIX: Record<QueryTarget, string> = { code: 'Code', commits: 'Commits', issues: 'Issues' };

/** Reads Scan.incompleteDetails, dropping anything malformed. */
export function parseIncompleteQueries(raw: string | null | undefined): IncompleteQuery[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((q: any) =>
      q && typeof q.id === 'string' && typeof q.label === 'string' && QUERY_TARGETS.includes(q.target)
    ).map((q: any) => ({ id: q.id, label: q.label, target: q.target, reason: q.reason ?? 'error' }));
  } catch {
    return [];
  }
}

/** Everything the per-target scan loops share across queries. */
interface ScanContext {
  scanId: string;
  domain: string;
  signal: AbortSignal;
  seenHashes: Set<string>;
  domainValidationRegex: RegExp;
  processedBlobShas: Set<string>;
}

/**
 * Thrown to end a scan when GitHub has been unreachable for several queries in
 * a row (each already retried with backoff). Carrying on would only burn time
 * producing a scan that looks clean but searched nothing.
 */
const GITHUB_UNREACHABLE = 'GITHUB_UNREACHABLE';
const MAX_CONSECUTIVE_TRANSIENT_FAILURES = 3;

type QueryOutcome = 'ok' | 'partial' | 'failed';

/**
 * Persist findings in atomic batch transactions to minimize SQLite write-lock contention.
 */
async function saveFindingsBatch(items: any[]): Promise<any[]> {
  if (!items || items.length === 0) return [];
  const results: any[] = [];
  const BATCH_SIZE = 20;
  for (let i = 0; i < items.length; i += BATCH_SIZE) {
    const chunk = items.slice(i, i + BATCH_SIZE);
    const created = await prisma.$transaction(
      chunk.map(data => prisma.finding.create({ data, include: { secrets: true, committers: true } }))
    );
    results.push(...created);
  }
  return results;
}

class ScannerService {
  private githubService: GitHubService;

  // Per-scan coverage bookkeeping (a ScannerService is built per scan).
  private coverage = {
    attempted: 0,
    failed: 0,             // query returned nothing because every request for it failed
    // failed + partial (lost some result pages), by query id. A query that
    // succeeds on retry is removed.
    incomplete: new Map<string, IncompleteQuery>(),
    consecutiveTransient: 0,
    lastError: undefined as any,
  };

  constructor(githubToken: string) {
    this.githubService = new GitHubService(githubToken);
  }

  /**
   * Record how a query went. Throws GITHUB_UNREACHABLE once several queries
   * in a row have failed because GitHub could not be reached.
   */
  private recordQueryOutcome(
    target: QueryTarget,
    query: ResolvedQuery,
    error: any | undefined,
    outcome: QueryOutcome
  ): void {
    this.coverage.attempted++;
    if (outcome === 'ok') {
      this.coverage.incomplete.delete(query.id);
      this.coverage.consecutiveTransient = 0;
      return;
    }

    const reason = classifyGitHubFailure(error);
    this.coverage.incomplete.set(query.id, { id: query.id, label: query.label, target, reason });
    if (outcome === 'failed') this.coverage.failed++;
    this.coverage.lastError = error;
    logger.warn(
      `Query "${TARGET_PREFIX[target]}: ${query.label}" ${outcome === 'failed' ? 'skipped' : 'incomplete (lost result pages)'} ` +
      `[${reason}]: ${error?.message ?? error}`
    );

    if (isTransientGitHubError(error)) {
      this.coverage.consecutiveTransient++;
      if (this.coverage.consecutiveTransient >= MAX_CONSECUTIVE_TRANSIENT_FAILURES) {
        throw new Error(GITHUB_UNREACHABLE);
      }
    } else {
      this.coverage.consecutiveTransient = 0;
    }
  }

  /** Errors that must escape the per-query and per-phase catch blocks. */
  private isFatalScanError(error: any, signal: AbortSignal): boolean {
    return error?.message === 'SCAN_CANCELLED' || error?.message === GITHUB_UNREACHABLE || signal.aborted;
  }

  private coverageCounts() {
    const incomplete = Array.from(this.coverage.incomplete.values());
    return {
      incompleteQueries: incomplete.length,
      incompleteDetails: incomplete.length > 0 ? JSON.stringify(incomplete) : null,
      skippedFiles: this.githubService.failedFileFetches,
    };
  }

  /**
   * Content hashes of every secret already stored for this domain, so a new
   * scan (or a retry) never saves the same secret twice.
   */
  private async loadSeenHashes(domain: string): Promise<Set<string>> {
    const existingSecrets = await prisma.secret.findMany({
      where: {
        finding: {
          scan: {
            domain: { name: domain },
            status: 'COMPLETED'
          }
        }
      },
      select: {
        content: true,
        finding: {
          select: {
            repository: true,
            filePath: true
          }
        }
      }
    });

    const seen = new Set<string>();
    for (const s of existingSecrets) {
      seen.add(this.hashContent(s.content + s.finding.repository + s.finding.filePath));
    }
    logger.info(`Loaded ${seen.size} existing content hashes for deduplication`);
    return seen;
  }

  /** Rejects domain names that only appear inside a longer word. */
  private buildDomainValidationRegex(domain: string): RegExp {
    // Allowed prefixes: start-of-string, digits, dots, slashes, @, etc.
    // Blocked prefix: any ASCII letter [a-zA-Z].
    const escapedDomainForRegex = domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(?<![a-zA-Z])${escapedDomainForRegex}`, 'i');
  }

  /** Runs queries of one target through that target's scan loop. */
  private runQueries(
    target: QueryTarget,
    queries: ResolvedQuery[],
    ctx: ScanContext,
    onProgress: (step: number, total: number, message: string) => Promise<void>
  ): Promise<any[]> {
    const { scanId, domain, signal, seenHashes, domainValidationRegex, processedBlobShas } = ctx;
    switch (target) {
      case 'code':
        return this.scanCode(scanId, domain, queries, signal, seenHashes, domainValidationRegex, processedBlobShas, onProgress);
      case 'commits':
        return this.scanCommits(scanId, domain, queries, signal, seenHashes, domainValidationRegex, onProgress);
      case 'issues':
        return this.scanIssues(scanId, domain, queries, signal, seenHashes, domainValidationRegex, onProgress);
    }
  }

  /**
   * Runs the given incomplete queries once more, updating the coverage
   * bookkeeping as each finishes. Stops early, keeping the rest listed, if
   * GitHub stays unreachable; a cancelled scan still throws.
   */
  private async retryQueries(
    pending: IncompleteQuery[],
    ctx: ScanContext,
    hooks: {
      onStart?: (index: number, total: number, query: IncompleteQuery) => Promise<unknown>;
      onDone?: () => Promise<unknown>;
    } = {}
  ): Promise<any[]> {
    const findings: any[] = [];
    this.coverage.consecutiveTransient = 0;

    for (let i = 0; i < pending.length; i++) {
      const item = pending[i];
      if (ctx.signal.aborted) throw new Error(SCAN_CANCELLED);

      // Resolved by id, ignoring the user's current toggles: the query was
      // part of this scan, so retrying it completes that scan.
      const [query] = resolveQueriesForTarget(item.target, new Set([item.id]), ctx.domain);
      if (!query) {
        logger.warn(`Incomplete query ${item.id} is no longer in the catalog; it cannot be retried and is dropped`);
        this.coverage.incomplete.delete(item.id);
        await hooks.onDone?.();
        continue;
      }

      await hooks.onStart?.(i + 1, pending.length, item);
      logger.info(`Retrying incomplete query ${i + 1}/${pending.length}: ${TARGET_PREFIX[item.target]}: ${item.label}`);
      try {
        findings.push(...await this.runQueries(item.target, [query], ctx, async () => {}));
      } catch (error: any) {
        if (error?.message !== GITHUB_UNREACHABLE) throw error;
        logger.warn(`GitHub still unreachable; stopped retrying with ${pending.length - i} quer(ies) left incomplete`);
        await hooks.onDone?.();
        break;
      }
      await hooks.onDone?.();
    }
    return findings;
  }

  /**
   * Check if a scan is currently running
   */
  static isRunning(scanId: string): boolean {
    return activeScans.has(scanId);
  }

  /** True while this completed scan's incomplete queries are being retried. */
  static isRetrying(scanId: string): boolean {
    return retryingScans.has(scanId);
  }

  /**
   * Marks the domain busy for a retry of this scan. Synchronous, so two
   * requests racing for the same domain cannot both win; false if taken.
   */
  static claimRetry(scanId: string, domainId: string): boolean {
    if (retryingScans.has(scanId) || ScannerService.isDomainRetrying(domainId)) return false;
    retryingScans.set(scanId, domainId);
    return true;
  }

  /** True while any scan of this domain is having its incomplete queries retried. */
  static isDomainRetrying(domainId: string): boolean {
    for (const id of retryingScans.values()) if (id === domainId) return true;
    return false;
  }

  /**
   * After a restart, finish off retries the old process was running: their
   * findings and the still-incomplete list were saved as they went, so only
   * the phase marker and the cached totals need fixing.
   */
  static async reconcileInterruptedRetries(): Promise<void> {
    const stale = await prisma.scan.findMany({
      where: { status: 'COMPLETED', currentPhase: RETRYING_PHASE },
      select: { id: true },
    });
    if (stale.length === 0) return;
    const ids = stale.map(s => s.id);
    await prisma.scan.updateMany({
      where: { id: { in: ids } },
      data: { currentPhase: 'COMPLETED', progressPercent: 100, errorMessage: null },
    });
    await recountScanTotals(ids);
    logger.warn(`Reconciled ${ids.length} interrupted retr(ies) of incomplete queries`);
  }

  /**
   * Get all active scan IDs
   */
  static getActiveScans(): string[] {
    return Array.from(activeScans.keys());
  }

  /**
   * Execute a full scan for a domain
   */
  async executeScan(scanId: string, domain: string, options: { userId: string }): Promise<void> {
    const { userId } = options;

    // Resolve the user's enabled queries up front — this drives both which
    // phases run and the denominator of the progress percentage.
    const enabledIds = await getEnabledQueryIds(userId);
    const codeQueries = resolveQueriesForTarget('code', enabledIds, domain);
    const commitQueries = resolveQueriesForTarget('commits', enabledIds, domain);
    const issueQueries = resolveQueriesForTarget('issues', enabledIds, domain);

    const includeCode = codeQueries.length > 0;
    const includeCommits = commitQueries.length > 0;
    const includeIssues = issueQueries.length > 0;
    const totalSteps = codeQueries.length + commitQueries.length + issueQueries.length;

    // Create abort controller for this scan
    const abortController = new AbortController();
    activeScans.set(scanId, abortController);
    const signal = abortController.signal;
    this.githubService.setAbortSignal(signal);

    // Track global step counter for percentage
    let completedSteps = 0;
    let lastProgressUpdate = 0;

    const updateProgress = async (
      phase: string, stepInPhase: number, totalInPhase: number, message: string, findingsCount: number,
      percentOverride?: number
    ) => {
      const percent = percentOverride ?? (totalSteps > 0 ? Math.round((completedSteps / totalSteps) * 100) : 100);

      const now = Date.now();
      // Debounce database updates to prevent SQLite locking (update every 1s or if complete)
      if (now - lastProgressUpdate < 1000 && percent < 100) return;
      lastProgressUpdate = now;

      const progressData = JSON.stringify({
        percent,
        phase,
        step: stepInPhase,
        totalSteps: totalInPhase,
        message,
        findings: findingsCount
      });
      try {
        await prisma.scan.update({
          where: { id: scanId },
          data: {
            progressPercent: percent,
            currentPhase: phase,
            progressDetails: progressData,
            errorMessage: `PROGRESS:${progressData}` // Backward compatibility
          }
        });
      } catch (e) {
        // Non-critical
      }
    };

    try {
      // Update scan status to RUNNING
      await prisma.scan.update({
        where: { id: scanId },
        data: {
          status: 'RUNNING',
          startedAt: new Date()
        }
      });

      logger.info(
        `Starting scan ${scanId} for domain: ${domain} — ${totalSteps} enabled queries ` +
        `(code: ${codeQueries.length}, commits: ${commitQueries.length}, issues: ${issueQueries.length})`
      );

      // Build a regex that validates the domain is NOT preceded by a letter.
      // This filters out substring false positives (e.g. "mailexample.com" when scanning "example.com").
      const domainValidationRegex = this.buildDomainValidationRegex(domain);

      const allRawFindings: any[] = [];
      const processedBlobShas = new Set<string>();

      // Cross-scan deduplication: pre-load content hashes of ALL existing secrets
      // for this domain so that re-scanning the same domain never creates duplicates.
      const seenContentHashes = await this.loadSeenHashes(domain);
      const ctx: ScanContext = {
        scanId, domain, signal, seenHashes: seenContentHashes, domainValidationRegex, processedBlobShas,
      };

      const checkAbort = () => {
        if (signal.aborted) {
          throw new Error('SCAN_CANCELLED');
        }
      };

      // 1. Scan code repositories
      if (includeCode) {
        checkAbort();
        logger.info(`Phase 1/3: Scanning code repositories (${codeQueries.length} queries)...`);
        const codeFindings = await this.scanCode(scanId, domain, codeQueries, signal, seenContentHashes, domainValidationRegex, processedBlobShas, async (step, total, msg) => {
          completedSteps = step;
          await updateProgress('code', step, total, msg, allRawFindings.length);
        });
        allRawFindings.push(...codeFindings);
        completedSteps = codeQueries.length;
      }

      // 2. Scan commits
      if (includeCommits) {
        checkAbort();
        logger.info(`Phase 2/3: Scanning commits (${commitQueries.length} queries)...`);
        const commitFindings = await this.scanCommits(scanId, domain, commitQueries, signal, seenContentHashes, domainValidationRegex, async (step, total, msg) => {
          completedSteps = codeQueries.length + step;
          await updateProgress('commits', step, total, msg, allRawFindings.length);
        });
        allRawFindings.push(...commitFindings);
        completedSteps = codeQueries.length + commitQueries.length;
      }

      // 3. Scan issues
      if (includeIssues) {
        checkAbort();
        logger.info(`Phase 3/3: Scanning issues (${issueQueries.length} queries)...`);
        const issueFindings = await this.scanIssues(scanId, domain, issueQueries, signal, seenContentHashes, domainValidationRegex, async (step, total, msg) => {
          completedSteps = codeQueries.length + commitQueries.length + step;
          await updateProgress('issues', step, total, msg, allRawFindings.length);
        });
        allRawFindings.push(...issueFindings);
        completedSteps = totalSteps;
      }

      // 4. One more try for queries GitHub failed (rate limit outlasting every
      // wait, timeouts, outage). Files already examined are skipped, so a
      // query that lost only its last pages costs only those pages.
      if (this.coverage.incomplete.size > 0) {
        checkAbort();
        const pending = Array.from(this.coverage.incomplete.values());
        logger.info(`Retrying ${pending.length} incomplete quer(ies) before finishing scan ${scanId}`);
        const retryFindings = await this.retryQueries(pending, ctx, {
          onStart: (i, n, q) => updateProgress(
            'retry', i, n, `Retrying incomplete query ${i}/${n}: ${q.label}`, allRawFindings.length, 99
          ),
        });
        allRawFindings.push(...retryFindings);
      }

      checkAbort();

      logger.info(`Scan ${scanId} found ${allRawFindings.length} unique findings`);

      // Count by criticality
      const counts = { criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0, infoCount: 0 };
      for (const f of allRawFindings) {
        switch (f.criticality) {
          case 'CRITICAL': counts.criticalCount++; break;
          case 'HIGH': counts.highCount++; break;
          case 'MEDIUM': counts.mediumCount++; break;
          case 'LOW': counts.lowCount++; break;
          case 'INFO': counts.infoCount++; break;
        }
      }

      // Every query failed: this is not an empty result, it is a scan that
      // never reached GitHub (or was rejected by it).
      if (this.coverage.attempted > 0 && this.coverage.failed === this.coverage.attempted) {
        const lastError = this.coverage.lastError;
        throw isTransientGitHubError(lastError) ? new Error(GITHUB_UNREACHABLE) : lastError;
      }

      const coverage = this.coverageCounts();
      if (coverage.incompleteQueries > 0 || coverage.skippedFiles > 0) {
        logger.warn(
          `Scan ${scanId} completed with gaps: ${coverage.incompleteQueries} incomplete quer(ies), ` +
          `${coverage.skippedFiles} file(s) not fetched`
        );
      }

      // Update scan with results
      await prisma.scan.update({
        where: { id: scanId },
        data: {
          status: 'COMPLETED',
          completedAt: new Date(),
          totalFindings: allRawFindings.length,
          ...coverage,
          progressPercent: 100,
          currentPhase: 'COMPLETED',
          progressDetails: JSON.stringify({
            percent: 100,
            phase: 'COMPLETED',
            step: totalSteps,
            totalSteps,
            message: 'Scan completed successfully',
            findings: allRawFindings.length
          }),
          errorMessage: null,
          ...counts
        }
      });

      // A finding can be triaged as a false positive while the scan is still
      // running; recount from the stored rows so those stay excluded.
      await recountScanTotals([scanId]);

      // Update domain last scan time
      const scan = await prisma.scan.findUnique({ where: { id: scanId }, include: { domain: true } });
      if (scan) {
        await prisma.domain.update({ where: { id: scan.domainId }, data: { lastScanAt: new Date() } });
      }

      logger.info(`Scan ${scanId} completed successfully`);
    } catch (error: any) {
      if (error.message === 'SCAN_CANCELLED') {
        logger.info(`Scan ${scanId} was cancelled by user`);
        await prisma.scan.update({
          where: { id: scanId },
          data: {
            status: 'CANCELLED',
            completedAt: new Date(),
            currentPhase: 'CANCELLED',
            errorMessage: 'Scan cancelled by user'
          }
        });
        return;
      }

      const errorMessage = error.message || 'Unknown error occurred';
      const isGitHubError = error.status === 403 || error.status === 401 || error.status === 422;
      const detailedMessage = error.message === GITHUB_UNREACHABLE
        ? 'Lost connection to GitHub: queries kept failing after retries (network down, computer asleep, or GitHub outage). ' +
          'Findings saved before the connection dropped are kept. Run the scan again once the connection is back.'
        : isGitHubError
          ? `GitHub API Error (${error.status}): ${errorMessage}. Please check your GitHub token and rate limits.`
          : `Scan Error: ${errorMessage}`;

      logger.error(`Scan ${scanId} failed:`, error);
      await prisma.scan.update({
        where: { id: scanId },
        data: {
          status: 'FAILED',
          completedAt: new Date(),
          currentPhase: 'FAILED',
          errorMessage: detailedMessage,
          ...this.coverageCounts()
        }
      });

      throw error;
    } finally {
      activeScans.delete(scanId);
    }
  }

  /**
   * Scan code repositories
   */
  private async scanCode(
    scanId: string,
    domain: string,
    queries: ResolvedQuery[],
    signal: AbortSignal,
    seenHashes: Set<string>,
    domainValidationRegex: RegExp,
    processedBlobShas: Set<string>,
    onProgress: (step: number, total: number, message: string) => Promise<void>
  ): Promise<any[]> {
    const findings: any[] = [];

    try {
      const domainPatterns = getDomainPatterns(domain);
      const allPatterns = [...SECRET_PATTERNS, ...domainPatterns];

      let queryIndex = 0;
      let skippedQueries = 0;
      // Identify email-specific queries for multi-page logging
      const emailQueryPrefix = `"@${domain}"`;
      for (const resolved of queries) {
        const { label, query } = resolved;
        if (signal.aborted) break;
        queryIndex++;
        await onProgress(queryIndex, queries.length, `Code: ${label}`);

        // All code queries get multi-page fetching up to GitHub's hard max (10 pages x 100 = 1000 results)
        const isEmailQuery = query.startsWith(emailQueryPrefix);
        const pagesToFetch = 10;
        const perPage = 100; // GitHub's maximum

        // Dual-query strategy: GitHub returns DIFFERENT results depending on fork qualifier.
        // - No qualifier: returns source repos + wikis but excludes forks
        // - fork:only: returns fork-exclusive repos
        // We run BOTH and merge by SHA to get maximum coverage.
        const queriesToRun = [query, `${query} fork:only`];
        const seenShas = new Set<string>();
        const allPageResults: any[] = [];
        let queryError: any;
        let outcome: QueryOutcome = 'ok';

        variants: for (const searchQuery of queriesToRun) {
          if (signal.aborted) break;
          for (let page = 1; page <= pagesToFetch; page++) {
            if (signal.aborted) break;
            try {
              const pageResults = await this.githubService.searchCode(searchQuery, {
                perPage,
                page
              });
              for (const result of pageResults) {
                // Cross-query and intra-query deduplication by blob SHA
                if (!processedBlobShas.has(result.sha) && !seenShas.has(result.sha)) {
                  seenShas.add(result.sha);
                  processedBlobShas.add(result.sha);
                  allPageResults.push(result);
                }
              }
              // If we got fewer results than perPage, no more pages to fetch
              if (pageResults.length < perPage) break;
            } catch (pageError: any) {
              if (pageError.status === 422) {
                logger.warn(`Query ${queryIndex}/${queries.length} skipped (GitHub 422 query parse error): ${searchQuery.substring(0, 80)}`);
                break; // Stop pagination on parse error
              }
              queryError = pageError;
              if (page === 1 && searchQuery === query) {
                // The main variant returned nothing: the query is lost, and the
                // fork:only variant would hit the same outage.
                outcome = 'failed';
                break variants;
              }
              // Later page, or the fork:only variant: keep what we have.
              outcome = 'partial';
              break;
            }
          }
        }

        const results = allPageResults;
        try {
          logger.info(`Query ${queryIndex}/${queries.length} "${label}"${isEmailQuery ? ' [EMAIL-MULTI-PAGE]' : ''} → ${results.length} results`);

          let resultCount = 0;
          const pendingBatch: any[] = [];

          for (const result of results) {
            if (signal.aborted) break;
            resultCount++;

            // Domain substring validation: skip files where the domain only appears
            // as part of a larger word (e.g. "mailexample.com" when scanning "example.com")
            // We check content, file path, and repository name
            if (!domainValidationRegex.test(result.content) &&
                !domainValidationRegex.test(result.repository) &&
                !domainValidationRegex.test(result.filePath)) {
              logger.debug(`Skipping code result ${result.repository}/${result.filePath} (domain substring mismatch)`);
              continue;
            }

            const secrets = this.extractSecrets(result.content, allPatterns);

            // Yield event loop every 20 files to prevent blocking the entire node process during heavy regex computations
            if (resultCount % 20 === 0) {
              await new Promise(resolve => setImmediate(resolve));
            }

            // Also detect credential pairs in code files
            const credentialPairs = this.detectCredentialPairs(result.content, domain);
            const allSecrets = [...secrets, ...credentialPairs];

            const validSecrets = [];
            for (const secret of allSecrets) {
              const contentHash = this.hashContent(secret.content + result.repository + result.filePath);
              if (seenHashes.has(contentHash)) continue;
              seenHashes.add(contentHash);

              const context = extractContext(result.content, secret.matchIndex);
              if (secret.type !== 'CREDENTIAL_PAIR' && isFalsePositive(secret.content, context)) continue;

              const entropy = calculateEntropy(secret.content);

              const lineNumber = result.content.substring(0, secret.matchIndex).split('\n').length;

              let score: number;
              let criticality: string;

              if (secret.type === 'CREDENTIAL_PAIR') {
                score = 80;
                criticality = 'HIGH';
              } else if (secret.type === 'EMAIL' && credentialPairs.length > 0) {
                score = 55;
                criticality = 'MEDIUM';
              } else {
                score = calculateCriticalityScore({
                  type: secret.type,
                  content: secret.content,
                  context,
                  repository: result.repository,
                  entropy
                });
                criticality = scoreToCriticality(score);
              }

              validSecrets.push({
                ...secret,
                context,
                lineNumber,
                score,
                criticality
              });
            }

            if (validSecrets.length === 0) continue;

            const { score: fileScore, primaryType, criticality: fileCriticality } = calculateFileCriticalityScore(validSecrets);

            // Anchor fileUrl to the primary (highest scoring) secret's line number
            const primarySecret = validSecrets.reduce((prev, curr) => curr.score > prev.score ? curr : prev, validSecrets[0]);
            const primaryLine = primarySecret?.lineNumber;
            const anchoredFileUrl = result.htmlUrl
              ? (primaryLine ? `${result.htmlUrl.split('#')[0]}#L${primaryLine}` : result.htmlUrl)
              : undefined;

            // Fetch file's commit details and committer emails during the scan for each detected file
            let commitDetails: any = null;
            try {
              commitDetails = await this.githubService.getFileCommitDetails(result.repository, result.filePath);
            } catch (commitErr) {
              logger.warn(`Failed to fetch committer details during scan for ${result.repository}/${result.filePath}:`, commitErr);
            }

            pendingBatch.push({
              scanId,
              repository: result.repository,
              repositoryUrl: result.repositoryUrl,
              filePath: result.filePath,
              fileUrl: anchoredFileUrl,
              commitSha: commitDetails?.commitSha || result.commitSha,
              commitUrl: commitDetails?.commitUrl || result.commitUrl,
              commitDate: commitDetails?.commitDate,
              committerEmail: commitDetails?.primaryEmail || null,
              score: fileScore,
              primaryType,
              criticality: fileCriticality,
              committers: commitDetails?.committers && commitDetails.committers.length > 0 ? {
                create: commitDetails.committers.map((c: any) => ({
                  email: c.email,
                  name: c.name,
                  commitSha: c.commitSha,
                  commitDate: c.commitDate
                }))
              } : undefined,
              secrets: {
                create: validSecrets.map(s => ({
                  type: s.type,
                  criticality: s.criticality,
                  content: s.content,
                  contentPreview: createPreview(s.content),
                  context: s.context,
                  lineNumber: s.lineNumber
                }))
              }
            });

            // Flush in atomic batch of 20 to prevent holding SQLite locks
            if (pendingBatch.length >= 20) {
              const saved = await saveFindingsBatch(pendingBatch);
              findings.push(...saved);
              pendingBatch.length = 0;
            }
          }

          // Flush any remaining findings for this query
          if (pendingBatch.length > 0) {
            const saved = await saveFindingsBatch(pendingBatch);
            findings.push(...saved);
            pendingBatch.length = 0;
          }
        } catch (error: any) {
          if (this.isFatalScanError(error, signal)) throw error;
          // Skip GitHub API parsing errors (422) gracefully
          if (error.status === 422) {
            skippedQueries++;
            logger.warn(`Query ${queryIndex}/${queries.length} skipped (GitHub API 422 parsing error)`);
            continue;
          }
          logger.error(`Error processing query "${label}":`, error);
          queryError = error;
          if (outcome === 'ok') outcome = 'partial';
        }

        if (!signal.aborted) this.recordQueryOutcome('code', resolved, queryError, outcome);
      }
    } catch (error: any) {
      if (this.isFatalScanError(error, signal)) throw error;
      logger.error('Error in scanCode:', error);
    }

    return findings;
  }

  /**
   * Scan commits with targeted queries
   */
  private async scanCommits(
    scanId: string,
    domain: string,
    commitQueries: ResolvedQuery[],
    signal: AbortSignal,
    seenHashes: Set<string>,
    domainValidationRegex: RegExp,
    onProgress: (step: number, total: number, message: string) => Promise<void>
  ): Promise<any[]> {
    const findings: any[] = [];

    try {
      const allPatterns = [...SECRET_PATTERNS, ...getDomainPatterns(domain)];
      let queryIndex = 0;

      for (const resolved of commitQueries) {
        const { label, query } = resolved;
        if (signal.aborted) break;
        queryIndex++;
        await onProgress(queryIndex, commitQueries.length, `Commits: ${label}`);

        let queryError: any;
        let outcome: QueryOutcome = 'ok';
        try {
          const pagesToFetch = 10;
          const perPage = 100;
          const allPageResults: any[] = [];

          for (let page = 1; page <= pagesToFetch; page++) {
            if (signal.aborted) break;
            try {
              const pageResults = await this.githubService.searchCommits(query, { perPage, page });
              allPageResults.push(...pageResults);
              if (pageResults.length < perPage) break;
            } catch (pageError: any) {
              if (pageError.status === 422) {
                logger.warn(`Commit Query ${queryIndex}/${commitQueries.length} skipped (GitHub API 422 parsing error)`);
                break;
              }
              queryError = pageError;
              outcome = page === 1 ? 'failed' : 'partial';
              break;
            }
          }
          
          const results = allPageResults;
          logger.info(`Commit query ${queryIndex}/${commitQueries.length} "${query}" → ${results.length} results`);

          const pendingBatch: any[] = [];
          for (const result of results) {
            if (signal.aborted) break;

            // Domain substring validation: check message AND author/committer emails
            const authorEmailMatch = result.authorEmail && domainValidationRegex.test(result.authorEmail);
            const committerEmailMatch = result.committerEmail && domainValidationRegex.test(result.committerEmail);
            if (!domainValidationRegex.test(result.message) && !authorEmailMatch && !committerEmailMatch) {
              logger.debug(`Skipping commit ${result.commitSha} in ${result.repository} (domain substring mismatch)`);
              continue;
            }

            const secrets = this.extractSecrets(result.message, allPatterns);

            // Also extract emails from commit author/committer metadata (including subdomains)
            const escapedDomain = domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const emailRegex = new RegExp(`[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9-]+\\.)*${escapedDomain}(?![a-zA-Z0-9.-])`, 'i');
            if (result.authorEmail && emailRegex.test(result.authorEmail)) {
              secrets.push({ type: 'EMAIL', content: result.authorEmail, matchIndex: 0 });
            }
            if (result.committerEmail && emailRegex.test(result.committerEmail) && result.committerEmail !== result.authorEmail) {
              secrets.push({ type: 'EMAIL', content: result.committerEmail, matchIndex: 0 });
            }

            const validSecrets = [];
            for (const secret of secrets) {
              // The path component must equal the filePath stored below
              // (result.commitSha): executeScan rebuilds prior-scan hashes from
              // Finding.filePath, so any other value breaks cross-scan dedup.
              const contentHash = this.hashContent(secret.content + result.repository + result.commitSha);
              if (seenHashes.has(contentHash)) continue;
              seenHashes.add(contentHash);

              const context = result.message;
              if (isFalsePositive(secret.content, context)) continue;

              const entropy = calculateEntropy(secret.content);
              const score = calculateCriticalityScore({
                type: secret.type, content: secret.content, context,
                repository: result.repository, commitDate: result.commitDate, entropy
              });
              const criticality = scoreToCriticality(score);

              let lineNumber: number | undefined;
              if (typeof secret.matchIndex === 'number' && result.message) {
                lineNumber = result.message.substring(0, secret.matchIndex).split('\n').length;
              }

              validSecrets.push({
                type: secret.type,
                content: secret.content,
                contentPreview: createPreview(secret.content),
                context,
                lineNumber,
                score,
                criticality
              });
            }

            if (validSecrets.length === 0) continue;

            const { score: fileScore, primaryType, criticality: fileCriticality } = calculateFileCriticalityScore(validSecrets);

            // Determine valid committer emails for commit findings
            const committersToRecord: Array<{ email: string; name?: string; commitSha: string; commitDate: Date }> = [];
            const seenCommitters = new Set<string>();
            let primaryCommitterEmail: string | undefined;

            if (isValidCommitterEmail(result.committerEmail)) {
              const cleaned = cleanCommitterEmail(result.committerEmail)!;
              seenCommitters.add(cleaned);
              committersToRecord.push({
                email: cleaned,
                name: result.author,
                commitSha: result.commitSha,
                commitDate: result.commitDate
              });
              primaryCommitterEmail = cleaned;
            }

            if (isValidCommitterEmail(result.authorEmail)) {
              const cleaned = cleanCommitterEmail(result.authorEmail)!;
              if (!seenCommitters.has(cleaned)) {
                seenCommitters.add(cleaned);
                committersToRecord.push({
                  email: cleaned,
                  name: result.author,
                  commitSha: result.commitSha,
                  commitDate: result.commitDate
                });
                if (!primaryCommitterEmail) primaryCommitterEmail = cleaned;
              }
            }

            pendingBatch.push({
              scanId,
              repository: result.repository,
              repositoryUrl: result.repositoryUrl,
              filePath: result.commitSha,
              fileUrl: result.commitUrl,
              commitSha: result.commitSha,
              commitUrl: result.commitUrl,
              commitDate: result.commitDate,
              committerEmail: primaryCommitterEmail || null,
              score: fileScore,
              primaryType,
              criticality: fileCriticality,
              committers: committersToRecord.length > 0 ? {
                create: committersToRecord.map(c => ({
                  email: c.email,
                  name: c.name,
                  commitSha: c.commitSha,
                  commitDate: c.commitDate
                }))
              } : undefined,
              secrets: {
                create: validSecrets.map(s => ({
                  type: s.type,
                  criticality: s.criticality,
                  content: s.content,
                  contentPreview: s.contentPreview,
                  context: s.context,
                  lineNumber: s.lineNumber
                }))
              }
            });

            if (pendingBatch.length >= 20) {
              const saved = await saveFindingsBatch(pendingBatch);
              findings.push(...saved);
              pendingBatch.length = 0;
            }
          }

          if (pendingBatch.length > 0) {
            const saved = await saveFindingsBatch(pendingBatch);
            findings.push(...saved);
            pendingBatch.length = 0;
          }
        } catch (error: any) {
          if (this.isFatalScanError(error, signal)) throw error;
          logger.error(`Error processing commit query "${label}":`, error);
          queryError = error;
          if (outcome === 'ok') outcome = 'partial';
        }

        if (!signal.aborted) this.recordQueryOutcome('commits', resolved, queryError, outcome);
      }
    } catch (error: any) {
      if (this.isFatalScanError(error, signal)) throw error;
      logger.error('Error in scanCommits:', error);
    }

    return findings;
  }

  /**
   * Scan issues with targeted queries
   */
  private async scanIssues(
    scanId: string,
    domain: string,
    issueQueries: ResolvedQuery[],
    signal: AbortSignal,
    seenHashes: Set<string>,
    domainValidationRegex: RegExp,
    onProgress: (step: number, total: number, message: string) => Promise<void>
  ): Promise<any[]> {
    const findings: any[] = [];

    try {
      const allPatterns = [...SECRET_PATTERNS, ...getDomainPatterns(domain)];
      let queryIndex = 0;

      for (const resolved of issueQueries) {
        const { label, query } = resolved;
        if (signal.aborted) break;
        queryIndex++;
        await onProgress(queryIndex, issueQueries.length, `Issues: ${label}`);

        let queryError: any;
        let outcome: QueryOutcome = 'ok';
        try {
          const pagesToFetch = 10;
          const perPage = 100;
          const allPageResults: any[] = [];

          for (let page = 1; page <= pagesToFetch; page++) {
            if (signal.aborted) break;
            try {
              const pageResults = await this.githubService.searchIssues(query, { perPage, page });
              allPageResults.push(...pageResults);
              if (pageResults.length < perPage) break;
            } catch (pageError: any) {
              if (pageError.status === 422) {
                logger.warn(`Issue Query ${queryIndex}/${issueQueries.length} skipped (GitHub API 422 parsing error)`);
                break;
              }
              queryError = pageError;
              outcome = page === 1 ? 'failed' : 'partial';
              break;
            }
          }

          const results = allPageResults;
          logger.info(`Issue query ${queryIndex}/${issueQueries.length} "${label}" (${query}) → ${results.length} results`);

          const pendingBatch: any[] = [];
          for (const result of results) {
            if (signal.aborted) break;
            const content = `${result.title}\n\n${result.body}`;

            // Domain substring validation: skip issues where the domain only appears
            // as part of a larger word (e.g. "sub.example.com" when scanning "example.com")
            if (!domainValidationRegex.test(content)) {
              logger.debug(`Skipping issue ${result.url} (domain substring mismatch)`);
              continue;
            }

            const secrets = this.extractSecrets(content, allPatterns);

            // Also detect credential pairs (email + password in same issue)
            const credentialPairs = this.detectCredentialPairs(content, domain);
            const allSecrets = [...secrets, ...credentialPairs];

            const validSecrets = [];
            for (const secret of allSecrets) {
              // Use 'issue' + issueNumber as the unique path component
              // so cross-scan dedup works correctly per issue.
              const contentHash = this.hashContent(secret.content + result.repository + `issue-${result.issueNumber}`);
              if (seenHashes.has(contentHash)) continue;
              seenHashes.add(contentHash);

              const context = extractContext(content, secret.matchIndex);

              // Don't false-positive-filter credential pairs or passwords with explicit labels
              if (secret.type !== 'CREDENTIAL_PAIR' && isFalsePositive(secret.content, context)) continue;

              const entropy = calculateEntropy(secret.content);

              let score: number;
              let criticality: string;

              if (secret.type === 'CREDENTIAL_PAIR') {
                // Force HIGH for credential pairs — email:password is always HIGH severity
                score = 80;
                criticality = 'HIGH';
              } else if (secret.type === 'EMAIL') {
                // If there's a credential pair in the same content, bump email to MEDIUM
                const hasPairNearby = credentialPairs.length > 0;
                if (hasPairNearby) {
                  score = 55;
                  criticality = 'MEDIUM';
                } else {
                  score = calculateCriticalityScore({
                    type: secret.type, content: secret.content, context,
                    repository: result.repository, entropy
                  });
                  criticality = scoreToCriticality(score);
                }
              } else {
                score = calculateCriticalityScore({
                  type: secret.type, content: secret.content, context,
                  repository: result.repository, entropy
                });
                criticality = scoreToCriticality(score);
              }

              let lineNumber: number | undefined;
              if (typeof secret.matchIndex === 'number' && content) {
                lineNumber = content.substring(0, secret.matchIndex).split('\n').length;
              }

              validSecrets.push({
                type: secret.type,
                content: secret.content,
                contentPreview: createPreview(secret.content),
                context,
                lineNumber,
                score,
                criticality
              });
            }

            if (validSecrets.length === 0) continue;

            const { score: fileScore, primaryType, criticality: fileCriticality } = calculateFileCriticalityScore(validSecrets);

            pendingBatch.push({
              scanId,
              repository: result.repository,
              repositoryUrl: result.url,
              filePath: `issue-${result.issueNumber}`,
              issueNumber: result.issueNumber,
              score: fileScore,
              primaryType,
              criticality: fileCriticality,
              secrets: {
                create: validSecrets.map(s => ({
                  type: s.type,
                  criticality: s.criticality,
                  content: s.content,
                  contentPreview: s.contentPreview,
                  context: s.context,
                  lineNumber: s.lineNumber
                }))
              }
            });

            if (pendingBatch.length >= 20) {
              const saved = await saveFindingsBatch(pendingBatch);
              findings.push(...saved);
              pendingBatch.length = 0;
            }
          }

          if (pendingBatch.length > 0) {
            const saved = await saveFindingsBatch(pendingBatch);
            findings.push(...saved);
            pendingBatch.length = 0;
          }
        } catch (error: any) {
          if (this.isFatalScanError(error, signal)) throw error;
          logger.error(`Error processing issue query "${label}":`, error);
          queryError = error;
          if (outcome === 'ok') outcome = 'partial';
        }

        if (!signal.aborted) this.recordQueryOutcome('issues', resolved, queryError, outcome);
      }
    } catch (error: any) {
      if (this.isFatalScanError(error, signal)) throw error;
      logger.error('Error in scanIssues:', error);
    }

    return findings;
  }

  /**
   * Extract secrets from content using patterns
   */
  private extractSecrets(content: string, patterns: any[]): ExtractedSecret[] {
    const secrets: ExtractedSecret[] = [];

    for (const pattern of patterns) {
      if (pattern.pattern.global) {
        pattern.pattern.lastIndex = 0;
      }

      const matches = content.matchAll(pattern.pattern);
      for (const match of matches) {
        const matchedContent = match[0];
        const matchIndex = match.index || 0;

        if (pattern.entropyThreshold) {
          const entropy = calculateEntropy(matchedContent);
          if (entropy < pattern.entropyThreshold) continue;
        }

        secrets.push({ type: pattern.type, content: matchedContent, matchIndex });
      }
    }

    return secrets;
  }

  /**
   * Detect credential pairs (email + password in same content)
   * This is a critical CTI finding: exposed credentials in issues/code
   * Returns additional CREDENTIAL_PAIR findings when email + password co-occur
   */
  private detectCredentialPairs(content: string, domain: string): ExtractedSecret[] {
    const pairs: ExtractedSecret[] = [];
    const escapedDomain = domain.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    // Find all domain emails in content (including subdomains)
    const emailRegex = new RegExp(`[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9-]+\\.)*${escapedDomain}(?![a-zA-Z0-9.-])`, 'gi');
    const emails: { email: string; index: number }[] = [];
    let emailMatch;
    while ((emailMatch = emailRegex.exec(content)) !== null) {
      emails.push({ email: emailMatch[0], index: emailMatch.index });
    }

    if (emails.length === 0) return pairs;

    // Find all password-like values in content (very broad — catches "Password: test", "pwd=abc", etc.)
    const pwdRegex = /(?:password|passwd|pwd|pass)\s*[:=]\s*(\S+)/gi;
    const passwords: { full: string; value: string; index: number }[] = [];
    let pwdMatch;
    while ((pwdMatch = pwdRegex.exec(content)) !== null) {
      passwords.push({ full: pwdMatch[0], value: pwdMatch[1], index: pwdMatch.index });
    }

    if (passwords.length === 0) return pairs;

    // Also look for "User Name:" / "Username:" / "Login:" patterns near emails
    const userPassBlockRegex = /(?:user\s*(?:name)?|login|email|account)\s*[:=]\s*(\S+@\S+)[\s\S]{0,200}?(?:password|passwd|pwd|pass)\s*[:=]\s*(\S+)/gi;
    let blockMatch;
    while ((blockMatch = userPassBlockRegex.exec(content)) !== null) {
      const email = blockMatch[1];
      const password = blockMatch[2];
      // Only care about domain-matching emails (including subdomains)
      const lowerEmail = email.toLowerCase();
      const lowerDomain = domain.toLowerCase();
      if (lowerEmail.endsWith(`@${lowerDomain}`) || lowerEmail.endsWith(`.${lowerDomain}`)) {
        const pairContent = `${email}:${password}`;
        pairs.push({
          type: 'CREDENTIAL_PAIR',
          content: pairContent,
          matchIndex: blockMatch.index
        });
      }
    }

    // Fallback: if we found domain emails AND passwords within 500 chars of each other
    if (pairs.length === 0) {
      for (const email of emails) {
        for (const pwd of passwords) {
          const distance = Math.abs(email.index - pwd.index);
          if (distance < 500) {
            const pairContent = `${email.email}:${pwd.value}`;
            pairs.push({
              type: 'CREDENTIAL_PAIR',
              content: pairContent,
              matchIndex: Math.min(email.index, pwd.index)
            });
            break; // One pair per email
          }
        }
      }
    }

    return pairs;
  }

  /**
   * Hash content for deduplication
   */
  private hashContent(content: string): string {
    return crypto.createHash('sha256').update(content).digest('hex');
  }

  /**
   * Re-run only the queries a completed scan left incomplete, adding what they
   * find to that same scan. The scan stays COMPLETED throughout; findings and
   * the shrinking incomplete list are saved as each query finishes, so a
   * cancel, a GitHub outage or a server restart loses nothing already done.
   * Callers must check first that the scan is COMPLETED and its domain idle,
   * and claim the domain with claimRetry; this releases the claim when done.
   */
  async retryIncompleteQueries(scanId: string): Promise<void> {
    let scan;
    try {
      scan = await prisma.scan.findUnique({ where: { id: scanId }, include: { domain: true } });
    } catch (error) {
      retryingScans.delete(scanId);
      throw error;
    }
    const pending = parseIncompleteQueries(scan?.incompleteDetails);
    if (!scan || scan.status !== 'COMPLETED' || pending.length === 0) {
      retryingScans.delete(scanId);
      if (!scan || scan.status !== 'COMPLETED') throw new Error('Only a completed scan can retry its incomplete queries');
      return;
    }

    const domain = scan.domain.name;
    const abortController = new AbortController();
    activeScans.set(scanId, abortController);
    retryingScans.set(scanId, scan.domainId);
    const signal = abortController.signal;
    this.githubService.setAbortSignal(signal);
    this.coverage.incomplete = new Map(pending.map(q => [q.id, q]));

    const persistCoverage = () => {
      const { incompleteQueries, incompleteDetails } = this.coverageCounts();
      return prisma.scan.update({ where: { id: scanId }, data: { incompleteQueries, incompleteDetails } });
    };
    const writeProgress = (step: number, total: number, message: string, percent: number) => {
      const details = JSON.stringify({ percent, phase: 'retry', step, totalSteps: total, message, findings: 0 });
      return prisma.scan.update({
        where: { id: scanId },
        data: { currentPhase: RETRYING_PHASE, progressPercent: percent, progressDetails: details },
      }).catch(() => { /* progress is cosmetic */ });
    };

    let outcome = 'finished';
    let added = 0;
    try {
      await writeProgress(0, pending.length, `Retrying ${pending.length} incomplete quer${pending.length === 1 ? 'y' : 'ies'}`, 0);
      logger.info(`Retrying ${pending.length} incomplete quer(ies) of scan ${scanId} (${domain})`);

      const ctx: ScanContext = {
        scanId,
        domain,
        signal,
        seenHashes: await this.loadSeenHashes(domain),
        domainValidationRegex: this.buildDomainValidationRegex(domain),
        processedBlobShas: new Set<string>(),
      };
      const findings = await this.retryQueries(pending, ctx, {
        onStart: (i, n, q) => writeProgress(
          i, n, `Retrying incomplete query ${i}/${n}: ${q.label}`, Math.round(((i - 1) / n) * 100)
        ),
        onDone: persistCoverage,
      });
      added = findings.length;
    } catch (error: any) {
      if (this.isFatalScanError(error, signal)) {
        outcome = 'cancelled';
        logger.info(`Retry of incomplete queries for scan ${scanId} was cancelled`);
      } else {
        outcome = 'failed';
        logger.error(`Retry of incomplete queries for scan ${scanId} failed:`, error);
      }
    } finally {
      try {
        const remaining = this.coverage.incomplete.size;
        const message = `Retried incomplete queries (${outcome}): ${pending.length - remaining} completed, ` +
          `${remaining} still incomplete, ${added} new finding(s)`;
        await prisma.scan.update({
          where: { id: scanId },
          data: {
            ...this.coverageCounts(),
            // Files a retry could not fetch add to the scan's original gaps.
            skippedFiles: scan.skippedFiles + this.githubService.failedFileFetches,
            currentPhase: 'COMPLETED',
            progressPercent: 100,
            progressDetails: JSON.stringify({
              percent: 100, phase: 'COMPLETED', step: pending.length, totalSteps: pending.length, message, findings: added,
            }),
            errorMessage: null,
          },
        });
        await recountScanTotals([scanId]);
        logger.info(`Scan ${scanId}: ${message}`);
      } finally {
        activeScans.delete(scanId);
        retryingScans.delete(scanId);
      }
    }
  }

  /**
   * Cancel a running scan
   */
  async cancelScan(scanId: string): Promise<boolean> {
    const controller = activeScans.get(scanId);

    if (controller) {
      controller.abort();
      logger.info(`Scan ${scanId} abort signal sent`);
      return true;
    }

    await prisma.scan.update({
      where: { id: scanId },
      data: { status: 'CANCELLED', completedAt: new Date(), errorMessage: 'Scan cancelled by user' }
    });

    logger.info(`Scan ${scanId} cancelled (was not actively running)`);
    return true;
  }
}

export default ScannerService;
