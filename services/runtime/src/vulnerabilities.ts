import { z } from 'zod';
import { vulnerabilityAssessmentSchema, type Actor, type Finding, type Coverage } from '@hivemagnus/embermend-contracts';
import { digest } from '@hivemagnus/embermend-store';
import { threatSignals } from '@hivemagnus/embermend-integrations';
import type { Embermend } from '@hivemagnus/embermend-core';
import { logger } from './log.js';

const packageSchema = z.object({ name: z.string(), installedVersion: z.string(), architecture: z.string(), fixedVersions: z.array(z.string()) }).strict();
const assessmentSchema = z.object({ engine: z.string(), engineVersion: z.string(), vendor: z.string(), platform: z.string(), observedAt: z.iso.datetime({ offset: true }), coverage: z.enum(['complete', 'partial', 'stale']), failures: z.array(z.string()), feed: z.object({ url: z.url(), generatedAt: z.iso.datetime({ offset: true }), sha256: z.string().regex(/^[a-f0-9]{64}$/) }), advisories: z.array(z.object({ definitionId: z.string(), title: z.string(), severity: z.string(), references: z.array(z.object({ source: z.string(), id: z.string(), url: z.string() })), cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)), packages: z.array(packageSchema), vendorDecision: z.literal('affected') })), definitionCount: z.number().int(), resultSha256: z.string().regex(/^[a-f0-9]{64}$/) });
type Advisory = z.infer<typeof assessmentSchema>['advisories'][number];
/**
 * What one assessment result may create. The result is written by the scanned host, so a
 * hostile or broken host could otherwise report advisories without end: each becomes findings,
 * and its CVEs become threat-feed lookups. A patched-late host has a few hundred advisories.
 */
export const VULNERABILITY_LIMITS = { advisories: 2000, packagesPerAdvisory: 100, cvesPerAdvisory: 100, findings: 2000, enrichedCves: 1000 } as const;
export type VulnerabilityLimits = { [K in keyof typeof VULNERABILITY_LIMITS]: number };
const severityRank: Record<Finding['severity'], number> = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
/**
 * Bound a result to the limits, keeping the most severe advisories when it is cut. `failures`
 * names each limit that was reached; a result that was cut is reported as partial coverage,
 * never as complete.
 */
export function boundAdvisories(advisories: readonly Advisory[], limits: VulnerabilityLimits = VULNERABILITY_LIMITS): { advisories: Advisory[]; failures: string[]; dropped: { advisories: number; packages: number; cves: number } } {
  const dropped = { advisories: 0, packages: 0, cves: 0 }; const kept: Advisory[] = []; let findings = 0;
  // A stable sort: advisories of one severity keep the order the engine reported them in.
  const ordered = [...advisories].sort((a, b) => severityRank[severityOf(b.severity)] - severityRank[severityOf(a.severity)]);
  for (const advisory of ordered) {
    if (kept.length >= limits.advisories || findings >= limits.findings) { dropped.advisories++; dropped.packages += advisory.packages.length; continue; }
    const packages = advisory.packages.slice(0, Math.min(limits.packagesPerAdvisory, limits.findings - findings)); const cves = advisory.cves.slice(0, limits.cvesPerAdvisory);
    dropped.packages += advisory.packages.length - packages.length; dropped.cves += advisory.cves.length - cves.length; findings += packages.length;
    kept.push({ ...advisory, packages, cves });
  }
  const failures = [...(dropped.advisories ? [`vulnerability-result-limit:advisories-dropped=${dropped.advisories}`] : []), ...(dropped.packages ? [`vulnerability-result-limit:packages-dropped=${dropped.packages}`] : []), ...(dropped.cves ? [`vulnerability-result-limit:cves-dropped=${dropped.cves}`] : [])];
  return { advisories: kept, failures, dropped };
}
export async function ingestVulnerabilities(service: Embermend, actor: Actor, request: z.infer<typeof vulnerabilityAssessmentSchema>, raw: Record<string, unknown>, operationId: string, options: { limits?: VulnerabilityLimits; signals?: typeof threatSignals } = {}) {
  const result = assessmentSchema.parse(request.kind === 'ubuntu' ? raw['ubuntuOval'] : raw['imageVulnerabilities']);
  const limits = options.limits ?? VULNERABILITY_LIMITS; const lookup = options.signals ?? threatSignals;
  const bounded = boundAdvisories(result.advisories, limits);
  const subject = request.targetId; const scope = { ...request.scope, targetIds: [subject] }; const evidenceId = digest(['vulnerability-evidence', operationId]);
  await service.evidence(actor, { id: evidenceId, scope, subjectId: subject, method: request.kind === 'ubuntu' ? 'ubuntu-oval.v1' : 'image-vulnerabilities.v1', observedAt: result.observedAt, digest: digest(result), content: result, sensitivity: 'ordinary', source: 'magnus' });
  // Most severe first, so the enrichment limit leaves out the least severe advisories' CVEs.
  const allCves = [...new Set(bounded.advisories.flatMap(item => item.cves))]; const cves = allCves.slice(0, limits.enrichedCves); const signals = [];
  for (let index = 0; index < cves.length; index += 100) signals.push(...await lookup(cves.slice(index, index + 100)));
  const failures = [...bounded.failures, ...(allCves.length > cves.length ? [`vulnerability-result-limit:cves-not-enriched=${allCves.length - cves.length}`] : [])];
  // A result that was cut did not examine everything it reported: partial, whatever the host said.
  const coverage: Coverage = { status: bounded.failures.length && result.coverage === 'complete' ? 'partial' : result.coverage, requested: [subject], examined: [subject], excluded: [], failures: [...failures, ...result.failures.map(item => item.slice(0, 200)).filter(Boolean)].slice(0, 100), mode: 'full', observedAt: result.observedAt };
  let count = 0;
  for (const advisory of bounded.advisories) for (const pkg of advisory.packages) {
    const identity = digest([request.kind, subject, advisory.definitionId, pkg.name, pkg.architecture]);
    const selected = signals.filter(item => advisory.cves.includes(item.cve));
    const severity = severityOf(advisory.severity);
    // Enrichment can raise an assessment priority. Missing or stale threat feeds
    // cannot turn a vendor finding into a negative decision.
    const base = severity === 'critical' ? 85 : severity === 'high' ? 70 : severity === 'medium' ? 45 : 25;
    const priority = Math.min(100, base + (selected.some(item => item.kev?.listed && !item.kev.stale) ? 10 : 0) + (selected.some(item => item.epss && !item.epss.stale && item.epss.score >= 0.1) ? 5 : 0));
    const finding: Finding = { id: identity, identity, scope, kind: request.kind === 'ubuntu' ? 'os-package' : 'image', component: subject, weakness: advisory.definitionId, title: advisory.title, severity, confidence: 1, validity: 'validated', rationale: 'Vendor applicability evaluated by the recorded engine against the observed package. Coverage and feed freshness remain separate from validity.', evidenceIds: [evidenceId], classifications: advisory.cves, priority, vulnerability: { advisoryId: advisory.definitionId, cves: advisory.cves, packageName: pkg.name, installedVersion: pkg.installedVersion, fixedVersions: pkg.fixedVersions, vendor: result.vendor, feedDigest: result.feed.sha256, feedGeneratedAt: result.feed.generatedAt, engineVersion: result.engineVersion, vendorDecision: 'affected', signals: selected } };
    await service.finding(actor, finding, { id: digest([identity, request.imageRef]), findingId: identity, subjectId: subject, branch: null, revision: null, artifactDigest: request.imageRef?.split('@sha256:')[1] ?? null, sourceState: 'not-applicable', runtimeState: 'affected', coverage, evidenceIds: [evidenceId], recurrenceOf: null }); count++;
  }
  if (bounded.failures.length) logger.warn('vulnerabilities.result_limited', { targetId: subject, kept: count, advisoriesDropped: bounded.dropped.advisories, packagesDropped: bounded.dropped.packages, cvesDropped: bounded.dropped.cves });
  return { evidenceId, count, coverage, enrichmentFailures: signals.filter(item => item.failures.length).length, ...(failures.length ? { limited: { ...bounded.dropped, cvesNotEnriched: allCves.length - cves.length } } : {}) };
}
function severityOf(input: string): Finding['severity'] {
  switch (input.toLowerCase()) { case 'critical': return 'critical'; case 'high': return 'high'; case 'medium': case 'moderate': return 'medium'; case 'low': case 'negligible': return 'low'; default: return 'unknown'; }
}
