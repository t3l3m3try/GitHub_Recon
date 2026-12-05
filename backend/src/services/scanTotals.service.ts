import prisma from '../config/database';

/**
 * Recalculate a scan's stored totals (totalFindings and per-criticality counts)
 * from its findings, leaving out any marked as false positives.
 *
 * Scan rows cache these numbers so lists of scans (Domains page, Dashboard's
 * recent scans) don't have to count findings on every render. Triage changes
 * them: a CRITICAL finding marked as a false positive must stop counting as
 * critical everywhere, so every write that flips `falsePositive` calls this.
 */
export async function recountScanTotals(scanIds: string[]): Promise<void> {
  const ids = Array.from(new Set(scanIds.filter(Boolean)));
  if (ids.length === 0) return;

  const groups = await prisma.finding.groupBy({
    by: ['scanId', 'criticality'],
    where: { scanId: { in: ids }, falsePositive: false },
    _count: { _all: true },
  });

  const totals = new Map(
    ids.map(id => [id, { totalFindings: 0, criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0, infoCount: 0 }])
  );

  for (const g of groups) {
    const t = totals.get(g.scanId)!;
    const n = g._count._all;
    t.totalFindings += n;
    switch (g.criticality) {
      case 'CRITICAL': t.criticalCount += n; break;
      case 'HIGH': t.highCount += n; break;
      case 'MEDIUM': t.mediumCount += n; break;
      case 'LOW': t.lowCount += n; break;
      case 'INFO': t.infoCount += n; break;
    }
  }

  await prisma.$transaction(
    Array.from(totals, ([id, data]) => prisma.scan.update({ where: { id }, data }))
  );
}
