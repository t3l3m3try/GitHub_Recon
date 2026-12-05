import { Request, Response } from 'express';
import prisma from '../config/database';
import { scopeFor } from '../middleware/auth.middleware';
import { logger } from '../utils/logger';
import { getMacroCategory } from '../utils/macroCategories';
import { SECRET_PATTERNS } from '../utils/patterns';
import { recountScanTotals } from '../services/scanTotals.service';

/**
 * Ids of in-scope findings where at least one committer's email belongs to the
 * domain that was scanned: user@fao.org or user@hq.fao.org for a scan of fao.org.
 *
 * Prisma can't compare a column with a column of a related table, so this runs
 * as SQL. It compares the email's tail with the domain name exactly (no LIKE),
 * so characters such as '_' in a name can't act as wildcards. Tenant isolation
 * is applied inside the query, and the caller still ANDs the result with the
 * scoped Prisma filter.
 */
async function findingIdsWithSameDomainCommitter(scope: ReturnType<typeof scopeFor>): Promise<string[]> {
  const isUnscoped = scope.unscoped ? 1 : 0;
  const orgId = scope.orgId ?? '';
  const rows = await prisma.$queryRaw<Array<{ id: string }>>`
    SELECT f.id
    FROM "Finding" f
    JOIN "Scan" s ON s.id = f."scanId"
    JOIN "Domain" d ON d.id = s."domainId"
    WHERE (${isUnscoped} = 1 OR d."orgId" = ${orgId})
      AND (
        lower(substr(f."committerEmail", -length(d.name) - 1)) IN ('@' || lower(d.name), '.' || lower(d.name))
        OR EXISTS (
          SELECT 1 FROM "FindingCommitter" c
          WHERE c."findingId" = f.id
            AND lower(substr(c.email, -length(d.name) - 1)) IN ('@' || lower(d.name), '.' || lower(d.name))
        )
      )
  `;
  return rows.map(r => r.id);
}

/**
 * Optional time window on GET /api/findings.
 *   dateField = 'detected' (Finding.createdAt, default) | 'modified' (Finding.commitDate,
 *               the last commit that touched the file)
 *   dateFrom / dateTo = ISO timestamps, either one optional, both inclusive.
 * Returns a Prisma condition, null when no window was requested, or an error message.
 */
function buildDateFilter(query: Request['query']): { condition: any } | { error: string } | null {
  const { dateField, dateFrom, dateTo } = query;
  if (!dateFrom && !dateTo) return null;

  const field = dateField === 'modified' ? 'commitDate' : dateField === undefined || dateField === 'detected' ? 'createdAt' : null;
  if (!field) return { error: "dateField must be 'detected' or 'modified'" };

  const range: { gte?: Date; lte?: Date } = {};
  for (const [key, raw] of [['gte', dateFrom], ['lte', dateTo]] as const) {
    if (!raw) continue;
    const parsed = new Date(String(raw));
    if (Number.isNaN(parsed.getTime())) return { error: `Invalid date: ${String(raw).slice(0, 40)}` };
    range[key] = parsed;
  }
  if (range.gte && range.lte && range.gte > range.lte) {
    return { error: 'dateFrom must be before dateTo' };
  }

  return { condition: { [field]: range } };
}

// Cache for mapping macro category IDs to active secret types
let macroCategoryTypesMap: Record<string, string[]> | null = null;

function getMacroCategoryTypes(categoryId: string): string[] {
  if (!macroCategoryTypesMap) {
    macroCategoryTypesMap = {};
    const allTypes = new Set<string>();
    
    // Collect all unique types from SECRET_PATTERNS
    for (const p of SECRET_PATTERNS) {
      allTypes.add(p.type);
    }
    // Add additional runtime types that are dynamically discovered
    allTypes.add('EMAIL');
    allTypes.add('CREDENTIAL_PAIR');
    
    // Group them by their macro category
    for (const type of allTypes) {
      const cat = getMacroCategory(type);
      if (!macroCategoryTypesMap[cat.id]) {
        macroCategoryTypesMap[cat.id] = [];
      }
      macroCategoryTypesMap[cat.id].push(type);
    }
  }
  return macroCategoryTypesMap[categoryId] || [];
}

/**
 * Findings Controller
 * Handles finding-related operations
 */

/**
 * Get all findings for a user
 * GET /api/findings
 */
export async function getFindings(req: Request, res: Response) {
  try {
    const userId = req.user?.id;
    const {
      page = 1,
      limit = 50,
      criticality,
      type,
      repository,
      domain,
      verified,
      falsePositive,
      search,
      scanId,
      committer
    } = req.query;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const where: any = { ...scope.finding };

    if (criticality) {
      where.criticality = criticality as string;
    }

    if (type) {
      const typeStr = type as string;
      if (typeStr.startsWith('MACRO_')) {
        const categoryId = typeStr.replace('MACRO_', '');
        const matchingTypes = getMacroCategoryTypes(categoryId);
        
        if (matchingTypes.length > 0) {
          where.primaryType = { in: matchingTypes };
        } else {
          where.primaryType = '__NONE__';
        }
      } else {
        const typeValues = typeStr.split(',');
        if (typeValues.length > 1) {
          where.primaryType = { in: typeValues };
        } else {
          where.primaryType = typeValues[0];
        }
      }
    }

    if (repository) {
      where.repository = {
        contains: repository as string
      };
    }

    if (domain) {
      // Merge with the tenant scope rather than replacing it
      where.scan = {
        ...where.scan,
        domain: { ...(where.scan?.domain ?? {}), name: domain as string }
      };
    }

    if (verified !== undefined) {
      where.verified = verified === 'true';
    }

    if (falsePositive !== undefined) {
      where.falsePositive = falsePositive === 'true';
    }

    const pageNum = Math.max(1, parseInt(String(page), 10) || 1);
    const limitNum = Math.min(200, Math.max(1, parseInt(String(limit), 10) || 50));

    if (committer) {
      where.AND = [
        ...(where.AND || []),
        {
          OR: [
            { committerEmail: { contains: committer as string } },
            { committers: { some: { email: { contains: committer as string } } } }
          ]
        }
      ];
    }

    if (search) {
      where.AND = [
        ...(where.AND || []),
        {
          OR: [
            { repository: { contains: search as string } },
            { filePath: { contains: search as string } },
            { committerEmail: { contains: search as string } },
            {
              secrets: {
                some: {
                  OR: [
                    { content: { contains: search as string } },
                    { context: { contains: search as string } }
                  ]
                }
              }
            }
          ]
        }
      ];
    }

    if (scanId) {
      where.scanId = scanId as string;
    }

    const dateFilter = buildDateFilter(req.query);
    if (dateFilter && 'error' in dateFilter) {
      return res.status(400).json({ error: dateFilter.error });
    }
    if (dateFilter) {
      where.AND = [...(where.AND || []), dateFilter.condition];
    }

    // committerInDomain=true → only findings committed by someone with an
    // email on the scanned domain (an insider), e.g. *@fao.org for fao.org.
    if (req.query.committerInDomain === 'true') {
      const ids = await findingIdsWithSameDomainCommitter(scope);
      where.AND = [...(where.AND || []), { id: { in: ids } }];
    }

    const skip = (pageNum - 1) * limitNum;

    const [findings, total] = await Promise.all([
      prisma.finding.findMany({
        where,
        include: {
          scan: {
            include: {
              domain: {
                include: {
                  organization: { select: { id: true, name: true, slug: true } }
                }
              }
            }
          },
          secrets: true,
          committers: true
        },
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
    logger.error('Error fetching findings:', error);
    res.status(500).json({ error: 'Failed to fetch findings' });
  }
}

/**
 * Get finding by ID
 * GET /api/findings/:id
 */
export async function getFinding(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const finding = await prisma.finding.findFirst({
      where: { id, ...scope.finding },
      include: {
        scan: {
          include: {
            domain: {
              include: {
                organization: { select: { id: true, name: true, slug: true } }
              }
            }
          }
        },
        secrets: true,
        committers: true
      }
    });

    if (!finding) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    res.json(finding);
  } catch (error: any) {
    logger.error('Error fetching finding:', error);
    res.status(500).json({ error: 'Failed to fetch finding' });
  }
}

/**
 * Update finding
 * PUT /api/findings/:id
 */
export async function updateFinding(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;
    const { verified, falsePositive, acknowledged, notes } = req.body;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const finding = await prisma.finding.findFirst({
      where: { id, ...scope.finding },
      include: { scan: true }
    });

    if (!finding) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    const updated = await prisma.finding.update({
      where: { id },
      data: {
        ...(verified !== undefined && { verified }),
        ...(falsePositive !== undefined && { falsePositive }),
        ...(acknowledged !== undefined && { acknowledged }),
        ...(notes !== undefined && { notes })
      }
    });

    if (falsePositive !== undefined && falsePositive !== finding.falsePositive) {
      await recountScanTotals([finding.scanId]);
    }

    logger.info(`Finding updated: ${id}`);

    res.json(updated);
  } catch (error: any) {
    logger.error('Error updating finding:', error);
    res.status(500).json({ error: 'Failed to update finding' });
  }
}

/**
 * Bulk update findings
 * POST /api/findings/bulk-update
 */
export async function bulkUpdateFindings(req: Request, res: Response) {
  try {
    const userId = req.user?.id;
    const { findingIds, updates } = req.body;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    if (!findingIds || !Array.isArray(findingIds) || findingIds.length === 0) {
      return res.status(400).json({ error: 'Finding IDs array is required' });
    }

    // Every id must be inside the requester's scope
    const scope = scopeFor(req);
    const findings = await prisma.finding.findMany({
      where: { id: { in: findingIds }, ...scope.finding },
      select: { id: true, scanId: true }
    });

    if (findings.length !== findingIds.length) {
      return res.status(403).json({ error: 'Access denied or findings not found' });
    }

    // Restrict the write to the ids we just authorised, and to the fields a
    // client is allowed to change.
    const allowed: any = {};
    if (typeof updates?.verified === 'boolean') allowed.verified = updates.verified;
    if (typeof updates?.falsePositive === 'boolean') allowed.falsePositive = updates.falsePositive;
    if (typeof updates?.acknowledged === 'boolean') allowed.acknowledged = updates.acknowledged;
    if (typeof updates?.notes === 'string') allowed.notes = updates.notes;

    if (Object.keys(allowed).length === 0) {
      return res.status(400).json({ error: 'No updatable fields provided' });
    }

    const result = await prisma.finding.updateMany({
      where: { id: { in: findings.map(f => f.id) } },
      data: allowed
    });

    if (allowed.falsePositive !== undefined) {
      await recountScanTotals(findings.map(f => f.scanId));
    }

    logger.info(`Bulk updated ${result.count} findings`);

    res.json({ updated: result.count });
  } catch (error: any) {
    logger.error('Error bulk updating findings:', error);
    res.status(500).json({ error: 'Failed to bulk update findings' });
  }
}

/**
 * Delete finding
 * DELETE /api/findings/:id
 */
export async function deleteFinding(req: Request, res: Response) {
  try {
    const { id } = req.params;
    const userId = req.user?.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    const finding = await prisma.finding.findFirst({
      where: { id, ...scope.finding },
      include: { scan: true }
    });

    if (!finding) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    await prisma.finding.delete({
      where: { id }
    });

    logger.info(`Finding deleted: ${id}`);

    res.json({ message: 'Finding deleted successfully' });
  } catch (error: any) {
    logger.error('Error deleting finding:', error);
    res.status(500).json({ error: 'Failed to delete finding' });
  }
}

/**
 * Export findings as CSV
 * GET /api/findings/export
 *
 * Gated by the finding:export permission, which an organization can withdraw
 * from all of its members via its canExport toggle.
 */
export async function exportFindings(req: Request, res: Response) {
  try {
    const { domain, criticality } = req.query;
    const scope = scopeFor(req);

    const where: any = { ...scope.finding };
    if (criticality) where.criticality = criticality as string;
    if (domain) {
      where.scan = { ...(where.scan ?? {}), domain: { ...(where.scan?.domain ?? {}), name: domain as string } };
    }

    const findings = await prisma.finding.findMany({
      where,
      include: {
        scan: {
          include: {
            domain: {
              include: {
                organization: { select: { id: true, name: true, slug: true } }
              }
            }
          }
        },
        secrets: true
      },
      orderBy: { score: 'desc' },
      take: 10000,
    });

    const escape = (value: any) => {
      const text = value === null || value === undefined ? '' : String(value);
      return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
    };

    const header = [
      'organization', 'domain', 'criticality', 'score', 'primaryType', 'repository', 'filePath',
      'committerEmail', 'fileUrl', 'commitDate', 'verified', 'falsePositive', 'acknowledged', 'secretCount', 'secretTypes',
    ];

    const rows = findings.map(f => [
      f.scan?.domain?.organization?.name, f.scan?.domain?.name, f.criticality, f.score, f.primaryType, f.repository, f.filePath,
      f.committerEmail ?? '', f.fileUrl, f.commitDate?.toISOString() ?? '', f.verified, f.falsePositive, f.acknowledged,
      f.secrets.length, Array.from(new Set(f.secrets.map(s => s.type))).join(' '),
    ].map(escape).join(','));

    const csv = [header.join(','), ...rows].join('\n');

    logger.info(`Findings exported by ${req.user?.email}: ${findings.length} row(s)`);

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="findings-${new Date().toISOString().slice(0, 10)}.csv"`);
    res.send(csv);
  } catch (error: any) {
    logger.error('Error exporting findings:', error);
    res.status(500).json({ error: 'Failed to export findings' });
  }
}

/**
 * Get findings statistics
 * GET /api/findings/stats
 * Optimized: uses groupBy instead of 8 separate COUNT queries
 */
export async function getStatistics(req: Request, res: Response) {
  try {
    const userId = req.user?.id;
    const { domain } = req.query;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const scope = scopeFor(req);
    // Everything in scope, triaged or not — only used to count false positives.
    const scopedWhere: any = { ...scope.finding };
    if (domain) {
      scopedWhere.scan = { ...(scopedWhere.scan ?? {}), domain: { ...(scopedWhere.scan?.domain ?? {}), name: domain as string } };
    }
    // Every other statistic leaves out findings triaged as false positives:
    // a discarded CRITICAL must not count as critical anywhere.
    const baseWhere: any = { ...scopedWhere, falsePositive: false };

    // Cross-org breakdown for a super admin viewing every organization at
    // once. Finding has no direct orgId (org is reached via scan -> domain),
    // so groupBy can't express this — a raw join is the only way to get counts
    // per organization without N+1 queries.
    const wantsOrgBreakdown = scope.unscoped && !domain;

    // Optimized queries:
    // 1. Group-by for criticality, types, top repositories, top files, top committers, top emails
    // 2. Fast SQL COUNT(DISTINCT) for unique files, repos, committers, and emails
    // scope.orgId, not req.user.orgId: a super admin filtering by organization
    // has no org of their own, so the latter would match nothing.
    const targetOrgId = scope.orgId ?? '';
    const targetDomain = (domain as string) ?? '';
    const isUnscoped = scope.unscoped ? 1 : 0;
    const hasDomain = domain ? 1 : 0;

    const [
      criticalityGroups,
      verifiedCount,
      falsePositiveCount,
      byType,
      topRepositories,
      topFiles,
      topEmails,
      topCommitters,
      countsRow,
      emailCountsRow,
      orgBreakdownRows
    ] = await Promise.all([
      prisma.finding.groupBy({
        by: ['criticality'],
        where: baseWhere,
        _count: true
      }),
      prisma.finding.count({ where: { ...baseWhere, verified: true } }),
      prisma.finding.count({ where: { ...scopedWhere, falsePositive: true } }),
      prisma.finding.groupBy({
        by: ['primaryType'],
        where: baseWhere,
        _count: true
      }),
      prisma.finding.groupBy({
        by: ['repository'],
        where: baseWhere,
        _count: true,
        orderBy: { _count: { repository: 'desc' } },
        take: 10
      }),
      prisma.finding.groupBy({
        by: ['filePath'],
        where: baseWhere,
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
        take: 10
      }),
      prisma.secret.groupBy({
        by: ['content'],
        where: { type: 'EMAIL', finding: baseWhere },
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
        take: 10
      }),
      prisma.finding.groupBy({
        by: ['committerEmail'],
        where: { ...baseWhere, committerEmail: { not: null } },
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
        take: 10
      }),
      // High-performance SQL COUNT(DISTINCT) for finding metrics in a single query
      prisma.$queryRaw<Array<{ uniqueRepositories: number; uniqueFiles: number; uniqueCommitters: number }>>`
        SELECT 
          COUNT(DISTINCT f.repository) AS uniqueRepositories,
          COUNT(DISTINCT f.filePath) AS uniqueFiles,
          COUNT(DISTINCT f.committerEmail) AS uniqueCommitters
        FROM "Finding" f
        JOIN "Scan" s ON s.id = f."scanId"
        JOIN "Domain" d ON d.id = s."domainId"
        WHERE NOT f."falsePositive"
          AND (${isUnscoped} = 1 OR d."orgId" = ${targetOrgId})
          AND (${hasDomain} = 0 OR d.name = ${targetDomain})
      `,
      // High-performance SQL COUNT(DISTINCT) for unique email addresses
      prisma.$queryRaw<Array<{ uniqueEmails: number }>>`
        SELECT 
          COUNT(DISTINCT sec.content) AS uniqueEmails
        FROM "Secret" sec
        JOIN "Finding" f ON f.id = sec."findingId"
        JOIN "Scan" s ON s.id = f."scanId"
        JOIN "Domain" d ON d.id = s."domainId"
        WHERE sec.type = 'EMAIL'
          AND NOT f."falsePositive"
          AND (${isUnscoped} = 1 OR d."orgId" = ${targetOrgId})
          AND (${hasDomain} = 0 OR d.name = ${targetDomain})
      `,
      // Per-organization totals, only computed for the unscoped all-orgs view
      wantsOrgBreakdown
        ? prisma.$queryRaw<Array<{ orgId: string; orgName: string; orgSlug: string; total: number; critical: number; high: number }>>`
            SELECT o.id as orgId, o.name as orgName, o.slug as orgSlug,
              COUNT(f.id) as total,
              SUM(CASE WHEN f.criticality = 'CRITICAL' THEN 1 ELSE 0 END) as critical,
              SUM(CASE WHEN f.criticality = 'HIGH' THEN 1 ELSE 0 END) as high
            FROM "Organization" o
            JOIN "Domain" d ON d."orgId" = o.id
            JOIN "Scan" s ON s."domainId" = d.id
            JOIN "Finding" f ON f."scanId" = s.id
            WHERE NOT f."falsePositive"
            GROUP BY o.id, o.name, o.slug
            ORDER BY total DESC
          `
        : Promise.resolve([])
    ]);

    // Build criticality map from groupBy result
    const critMap: Record<string, number> = {};
    let totalFindings = 0;
    for (const group of criticalityGroups) {
      critMap[group.criticality] = group._count;
      totalFindings += group._count;
    }

    const uniqueReposCount = Number(countsRow[0]?.uniqueRepositories ?? 0);
    const uniqueFilesCount = Number(countsRow[0]?.uniqueFiles ?? 0);
    const uniqueCommittersCount = Number(countsRow[0]?.uniqueCommitters ?? 0);
    const uniqueEmailsCount = Number(emailCountsRow[0]?.uniqueEmails ?? 0);

    res.json({
      overview: {
        total: totalFindings,
        byCriticality: {
          critical: critMap['CRITICAL'] || 0,
          high: critMap['HIGH'] || 0,
          medium: critMap['MEDIUM'] || 0,
          low: critMap['LOW'] || 0,
          info: critMap['INFO'] || 0
        },
        verified: verifiedCount,
        falsePositives: falsePositiveCount
      },
      byType: byType.map((item: any) => ({
        type: item.primaryType,
        count: item._count
      })),
      topRepositories: topRepositories.map((item: any) => ({
        repository: item.repository,
        count: item._count
      })),
      topFiles: topFiles.map((item: any) => ({
        filePath: item.filePath,
        count: item._count.id
      })),
      topCommitters: topCommitters.map((item: any) => ({
        email: item.committerEmail,
        count: item._count.id
      })),
      topEmails: topEmails.map((item: any) => ({
        email: item.content,
        count: item._count.id
      })),
      uniqueEmails: uniqueEmailsCount,
      uniqueFindingTypes: byType.length,
      uniqueRepositories: uniqueReposCount,
      uniqueFiles: uniqueFilesCount,
      uniqueCommitters: uniqueCommittersCount,
      byOrganization: (orgBreakdownRows as any[]).map((row) => ({
        orgId: row.orgId,
        orgName: row.orgName,
        orgSlug: row.orgSlug,
        total: Number(row.total),
        critical: Number(row.critical),
        high: Number(row.high),
      }))
    });
  } catch (error: any) {
    logger.error('Error fetching statistics:', error);
    res.status(500).json({ error: 'Failed to fetch statistics' });
  }
}


/**
 * Committer emails seen on findings in scope, most frequent first — feeds the
 * committer filter's suggestions on the Findings page.
 * GET /api/findings/committers
 */
export async function getCommitters(req: Request, res: Response) {
  try {
    const scope = scopeFor(req);
    const where: any = { ...scope.finding, committerEmail: { not: null } };
    if (req.query.domain) {
      where.scan = { ...(where.scan ?? {}), domain: { ...(where.scan?.domain ?? {}), name: String(req.query.domain) } };
    }

    const rows = await prisma.finding.groupBy({
      by: ['committerEmail'],
      where,
      _count: { id: true },
      orderBy: { _count: { id: 'desc' } },
      take: 500,
    });

    res.json(rows.map(r => ({ email: r.committerEmail, count: r._count.id })));
  } catch (error: any) {
    logger.error('Error fetching committers:', error);
    res.status(500).json({ error: 'Failed to fetch committers' });
  }
}
