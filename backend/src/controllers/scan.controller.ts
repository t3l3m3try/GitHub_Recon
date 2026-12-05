import { Request, Response } from 'express';
import prisma from '../config/database';
import ScannerService, { parseIncompleteQueries } from '../services/scanner.service';
import { getEnabledQueryIds } from '../services/queryPreferences.service';
import { scopeFor } from '../middleware/auth.middleware';
import { logger } from '../utils/logger';

/**
 * Scan Controller
 * Handles scan-related operations with proper stop/re-run support
 */

/**
 * Create and initiate a new scan
 * POST /api/scans
 */
export async function createScan(req: Request, res: Response) {
  try {
    const { domainId } = req.body;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    // Domain must be visible to the requester (their organization, or any for
    // a super admin) — an out-of-scope id is simply not found.
    const scope = scopeFor(req);
    const domain = await prisma.domain.findFirst({
      where: { id: domainId, ...scope.domain },
      include: { organization: true }
    });

    if (!domain) {
      return res.status(404).json({ error: 'Domain not found' });
    }

    if (domain.organization && !domain.organization.canRunScans) {
      return res.status(403).json({
        error: `Scanning is disabled for organization "${domain.organization.name}"`
      });
    }

    // Check if there's already a running scan for this domain
    const runningScan = await prisma.scan.findFirst({
      where: {
        domainId,
        status: { in: ['QUEUED', 'RUNNING'] }
      }
    });

    if (runningScan) {
      return res.status(409).json({
        error: 'A scan is already running for this domain. Cancel it first or wait for completion.',
        runningScanId: runningScan.id
      });
    }

    if (ScannerService.isDomainRetrying(domainId)) {
      return res.status(409).json({
        error: 'Incomplete queries are being retried for this domain. Stop the retry first or wait for it to finish.'
      });
    }

    // A scan with no enabled queries would do nothing — fail fast rather than
    // creating an empty scan record.
    const enabledQueryIds = await getEnabledQueryIds(userId);
    if (enabledQueryIds.size === 0) {
      return res.status(400).json({
        error: 'No queries are enabled. Enable at least one query in the Queries section before scanning.'
      });
    }

    // Create scan record
    const scan = await prisma.scan.create({
      data: {
        domainId,
        userId,
        status: 'QUEUED'
      }
    });

    logger.info(`Scan ${scan.id} created for domain: ${domain.name}`);

    // Start scan immediately in background
    setImmediate(async () => {
      try {
        const scanner = new ScannerService(process.env.GITHUB_TOKEN || '');
        await scanner.executeScan(scan.id, domain.name, { userId });
        logger.info(`Scan ${scan.id} completed successfully`);
      } catch (error: any) {
        logger.error(`Scan ${scan.id} failed:`, error);
      }
    });

    res.status(201).json(scan);
  } catch (error: any) {
    logger.error('Error creating scan:', error);
    res.status(500).json({ error: 'Failed to create scan' });
  }
}

/**
 * Get all scans for a user
 * GET /api/scans
 */
export async function getScans(req: Request, res: Response) {
  try {
    const userId = req.user?.id;
    const { page = 1, limit = 20, domainId, status } = req.query;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const where: any = { ...scope.scan };

    if (domainId) {
      where.domainId = domainId as string;
    }

    if (status) {
      where.status = status as string;
    }

    const pageNum = Math.max(1, parseInt(String(page), 10) || 1);
    const limitNum = Math.min(100, Math.max(1, parseInt(String(limit), 10) || 20));

    const skip = (pageNum - 1) * limitNum;

    const [scans, total] = await Promise.all([
      prisma.scan.findMany({
        where,
        include: {
          domain: {
            include: {
              organization: { select: { id: true, name: true, slug: true } }
            }
          }
        },
        orderBy: { createdAt: 'desc' },
        skip,
        take: limitNum
      }),
      prisma.scan.count({ where })
    ]);

    // Annotate with live running status and parsed progress
    const annotatedScans = scans.map(scan => {
      const isActive = ScannerService.isRunning(scan.id);
      let progress = null;
      if (scan.progressDetails) {
        try {
          progress = JSON.parse(scan.progressDetails);
        } catch { /* ignore parse errors */ }
      } else if (scan.errorMessage?.startsWith('PROGRESS:')) {
        try {
          progress = JSON.parse(scan.errorMessage.substring(9));
        } catch { /* ignore parse errors */ }
      }
      return {
        ...scan,
        incompleteDetails: parseIncompleteQueries(scan.incompleteDetails),
        isActivelyRunning: isActive,
        isRetrying: ScannerService.isRetrying(scan.id),
        progress,
        // Clear errorMessage when it's just progress data (not a real error)
        errorMessage: scan.errorMessage?.startsWith('PROGRESS:') ? null : scan.errorMessage,
      };
    });

    res.json({
      scans: annotatedScans,
      pagination: {
        page: pageNum,
        limit: limitNum,
        total,
        pages: Math.ceil(total / limitNum)
      }
    });
  } catch (error: any) {
    logger.error('Error fetching scans:', error);
    res.status(500).json({ error: 'Failed to fetch scans' });
  }
}

/**
 * Get scan by ID
 * GET /api/scans/:id
 */
export async function getScan(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const scan = await prisma.scan.findFirst({
      where: { id, ...scope.scan },
      include: {
        domain: {
          include: {
            organization: { select: { id: true, name: true, slug: true } }
          }
        },
        findings: {
          take: 10,
          orderBy: { score: 'desc' }
        }
      }
    });

    if (!scan) {
      return res.status(404).json({ error: 'Scan not found' });
    }

    // Add live status and parsed progress
    let progress = null;
    if (scan.progressDetails) {
      try {
        progress = JSON.parse(scan.progressDetails);
      } catch { /* ignore */ }
    } else if (scan.errorMessage?.startsWith('PROGRESS:')) {
      try {
        progress = JSON.parse(scan.errorMessage.substring(9));
      } catch { /* ignore */ }
    }
    const result = {
      ...scan,
      incompleteDetails: parseIncompleteQueries(scan.incompleteDetails),
      isActivelyRunning: ScannerService.isRunning(scan.id),
      isRetrying: ScannerService.isRetrying(scan.id),
      progress,
      errorMessage: scan.errorMessage?.startsWith('PROGRESS:') ? null : scan.errorMessage,
    };

    res.json(result);
  } catch (error: any) {
    logger.error('Error fetching scan:', error);
    res.status(500).json({ error: 'Failed to fetch scan' });
  }
}

/**
 * Get scan findings
 * GET /api/scans/:id/findings
 */
export async function getScanFindings(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;
    const {
      page = 1,
      limit = 50,
      criticality,
      type,
      verified,
      falsePositive
    } = req.query;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    // Verify the scan is within the requester's scope
    const scope = scopeFor(req);
    const scan = await prisma.scan.findFirst({ where: { id, ...scope.scan } });

    if (!scan) {
      return res.status(404).json({ error: 'Scan not found' });
    }

    const where: any = { scanId: id };

    if (criticality) {
      where.criticality = criticality as string;
    }

    if (type) {
      where.secrets = { some: { type: type as string } };
    }

    if (verified !== undefined) {
      where.verified = verified === 'true';
    }

    if (falsePositive !== undefined) {
      where.falsePositive = falsePositive === 'true';
    }

    const pageNum = Math.max(1, parseInt(String(page), 10) || 1);
    const limitNum = Math.min(200, Math.max(1, parseInt(String(limit), 10) || 50));

    const skip = (pageNum - 1) * limitNum;

    const [findings, total] = await Promise.all([
      prisma.finding.findMany({
        where,
        orderBy: { score: 'desc' },
        skip,
        take: limitNum
      }),
      prisma.finding.count({ where })
    ]);

    res.json({
      findings,
      pagination: {
        page: pageNum,
        limit: limitNum,
        total,
        pages: Math.ceil(total / limitNum)
      }
    });
  } catch (error: any) {
    logger.error('Error fetching scan findings:', error);
    res.status(500).json({ error: 'Failed to fetch findings' });
  }
}

/**
 * Re-run only the queries a completed scan left incomplete, adding the results
 * to that scan instead of running the whole scan again.
 * POST /api/scans/:id/retry-incomplete
 */
export async function retryIncompleteQueries(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const scan = await prisma.scan.findFirst({
      where: { id, ...scope.scan },
      include: { domain: { include: { organization: true } } }
    });

    if (!scan) {
      return res.status(404).json({ error: 'Scan not found' });
    }

    if (scan.domain.organization && !scan.domain.organization.canRunScans) {
      return res.status(403).json({
        error: `Scanning is disabled for organization "${scan.domain.organization.name}"`
      });
    }

    if (scan.status !== 'COMPLETED') {
      return res.status(400).json({ error: 'Only a completed scan can retry its incomplete queries' });
    }

    const pending = parseIncompleteQueries(scan.incompleteDetails);
    if (pending.length === 0) {
      return res.status(400).json({
        error: scan.incompleteQueries > 0
          ? 'This scan predates per-query tracking, so its incomplete queries are not known. Run the scan again to cover them.'
          : 'This scan has no incomplete queries'
      });
    }

    // The retry writes into this scan and shares its dedup set, so nothing
    // else may be scanning the domain at the same time.
    const runningScan = await prisma.scan.findFirst({
      where: { domainId: scan.domainId, status: { in: ['QUEUED', 'RUNNING'] } }
    });
    if (runningScan || !ScannerService.claimRetry(scan.id, scan.domainId)) {
      return res.status(409).json({ error: 'A scan or retry is already running for this domain.' });
    }

    const scanner = new ScannerService(process.env.GITHUB_TOKEN || '');
    setImmediate(() => {
      scanner.retryIncompleteQueries(scan.id).catch(error =>
        logger.error(`Retry of incomplete queries for scan ${scan.id} failed:`, error)
      );
    });

    logger.info(`Retry of ${pending.length} incomplete quer(ies) started for scan ${scan.id} by ${userId}`);
    res.status(202).json({ scanId: scan.id, queries: pending.length });
  } catch (error: any) {
    logger.error('Error retrying incomplete queries:', error);
    res.status(500).json({ error: 'Failed to retry incomplete queries' });
  }
}

/**
 * Cancel a scan
 * DELETE /api/scans/:id
 */
export async function cancelScan(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const scan = await prisma.scan.findFirst({ where: { id, ...scope.scan } });

    if (!scan) {
      return res.status(404).json({ error: 'Scan not found' });
    }

    const retrying = ScannerService.isRetrying(id);
    if (scan.status !== 'QUEUED' && scan.status !== 'RUNNING' && !retrying) {
      return res.status(400).json({ error: 'Cannot cancel a scan that is not queued or running' });
    }

    const scanner = new ScannerService(process.env.GITHUB_TOKEN || '');
    await scanner.cancelScan(id);

    res.json({ message: 'Scan cancelled successfully' });
  } catch (error: any) {
    logger.error('Error cancelling scan:', error);
    res.status(500).json({ error: 'Failed to cancel scan' });
  }
}
