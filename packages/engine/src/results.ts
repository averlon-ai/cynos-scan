/**
 * A scan's outcome, in upstream's GitHub Action vocabulary
 * (openai/codex-security github-action/src/results.ts at npm-v0.12.1, and main.ts).
 *
 * completed: the CLI's manifest says completed, it reported no warnings, the exit code is 0
 * (policy passed) or 1 (findings at or above fail-on-severity: policy failed), the scanned
 * revision is the checkout's, and findings.json passed validation (reports.ts). A dry run that
 * validated is skipped. One rule is ours: upstream's action takes only a scan of a commit, since
 * it reports against the commit, and a caller that accepts a working tree (the CLI) also takes a
 * scan of its checkout's uncommitted changes (scannedTarget). Anything else is failed: a cancelled scan, and a scan the manifest
 * records as anything but completed, whose available results upstream keeps. Upstream records
 * no coverage completeness (the field went in 0.3.0, and coverage.json itself in 0.8.0: the
 * manifest's scan.review keeps only the excluded paths), so there is no incomplete outcome: the
 * manifest's status is the scan's. Only a completed scan may reach code scanning, where a
 * partial analysis would close real alerts as fixed.
 */
import { SEVERITIES, type Severity } from './constants';
import { arr, at, text, type JsonObject } from './json';
import { stderrTail } from './sandbox';
import type { ContainerRun } from './scan-run';

export type ScanStatus = 'completed' | 'failed' | 'skipped';
export type PolicyStatus = 'passed' | 'failed' | 'not-evaluated';
export type ReportStatus = 'ready' | 'partial' | 'failed';

export interface Outcome {
  scanStatus: ScanStatus;
  policyStatus: PolicyStatus;
  reason: string;
  skipReason: string;
}

const SAVE_REJECTED = /Could not save the Codex Security scan: ([^\n]+)/;

/**
 * What upstream recorded scanning: a commit, or a working tree known by its snapshot digest.
 *
 * upstream's workbench picks the manifest's target kind from the checkout
 * (workbench_source_scopes.py, expected_target_kinds), and a clean checkout and a dirty one differ:
 *
 *   git_revision        a clean checkout: the commit
 *   git_diff            a diff: its head commit
 *   git_worktree        a checkout with uncommitted changes (an edit, an untracked file): the commit
 *                       it is at, and the digest of the content reviewed
 *   directory_snapshot  a directory without git: the digest
 *
 * So a scan's results belong to a commit only when there is no snapshot digest; otherwise they
 * belong to the snapshot, and the commit only says where the working tree started.
 */
export interface ScannedTarget {
  /** The commit scanned or the working tree is at (a diff's head), or '' when there is none. */
  revision: string;
  /** The working tree's or directory's snapshot digest; '' for a scan of a commit. */
  snapshotDigest: string;
}

/** The target upstream's manifest records, or undefined when the result has no manifest. */
export function scannedTarget(result: JsonObject): ScannedTarget | undefined {
  const target = at(result, 'manifest', 'scan', 'target');
  if (!target) return undefined;
  const kind = at(target, 'kind');
  if (kind === 'git_diff')
    return { revision: text(at(target, 'headRevision')), snapshotDigest: '' };
  if (kind === 'git_revision')
    return { revision: text(at(target, 'revision')), snapshotDigest: '' };
  const snapshotDigest = text(at(target, 'snapshotDigest'));
  if (kind === 'git_worktree') return { revision: text(at(target, 'revision')), snapshotDigest };
  return { revision: '', snapshotDigest };
}

/**
 * The scan's outcome by upstream's rules, and a working tree's when the caller accepts one
 * (acceptsWorkingTree: the CLI, whose results stay on the user's machine).
 */
export function classify(
  run: Pick<ContainerRun, 'exitCode' | 'stopStatus' | 'stopReason'>,
  result: JsonObject,
  findingsProblem: string,
  stderr: string,
  scannedSha: string,
  dryRun: boolean,
  acceptsWorkingTree = false
): Outcome {
  const failed = (reason: string): Outcome => ({
    scanStatus: 'failed',
    policyStatus: 'not-evaluated',
    reason: reason.slice(0, 500),
    skipReason: '',
  });
  if (run.stopStatus) return failed(run.stopReason);
  if (dryRun) {
    if (run.exitCode === 0)
      return {
        scanStatus: 'skipped',
        policyStatus: 'not-evaluated',
        reason: 'Configuration validated; no security scan performed',
        skipReason: 'dry-run',
      };
    return failed(
      `CLI configuration validation failed (exit ${run.exitCode}): ${stderrTail(stderr)}`
    );
  }
  if (result['status'] === 'failed' && typeof result['message'] === 'string')
    return failed(result['message']);
  const manifestStatus = text(at(result, 'manifest', 'scan', 'status'));
  const warnings = arr(result['warnings']);
  const exitedCompleted = run.exitCode === 0 || run.exitCode === 1;
  if (
    !result['manifest'] ||
    manifestStatus !== 'completed' ||
    warnings.length ||
    !exitedCompleted
  ) {
    const rejected = SAVE_REJECTED.exec(stderr);
    if (rejected?.[1]) return failed(`save rejected: ${rejected[1].trim()}`);
    // A scan upstream stopped short records why in its manifest: "Scan partial; available
    // results were retained."
    if (manifestStatus && manifestStatus !== 'completed')
      return failed(`scan ${manifestStatus} (exit ${run.exitCode}): available results were kept`);
    const tail = stderrTail(stderr);
    return failed(
      `CLI did not complete successfully (exit ${run.exitCode})${tail ? `: ${tail}` : ''}`
    );
  }
  // The scan must be of this checkout: its commit, or the working tree at that commit.
  const target = scannedTarget(result);
  if ((target?.revision ?? '') !== scannedSha)
    return failed('CLI scan revision does not match the requested checkout commit');
  // A working tree is no commit, and upstream's action takes only a commit's scan.
  if (scannedSha && target?.snapshotDigest && !acceptsWorkingTree)
    return failed(
      'CLI scan revision does not match the requested checkout commit: the checkout has uncommitted changes, so upstream scanned its working tree'
    );
  if (findingsProblem) return failed(findingsProblem);
  return run.exitCode === 1
    ? {
        scanStatus: 'completed',
        policyStatus: 'failed',
        reason: 'findings meet the configured failure threshold',
        skipReason: '',
      }
    : { scanStatus: 'completed', policyStatus: 'passed', reason: '', skipReason: '' };
}

/**
 * The CLI's own cost estimate, as upstream's action reports it: undefined when the CLI does not
 * price the model, as for cynos model ids.
 */
export function cliEstimatedCost(result: JsonObject): number | undefined {
  const usd = at(result, 'cost', 'estimatedUsd');
  return typeof usd === 'number' && Number.isFinite(usd) ? usd : undefined;
}

/** The number of findings per severity. */
export function severityCounts(findings: JsonObject | undefined): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map(level => [level, 0])) as Record<
    Severity,
    number
  >;
  for (const finding of arr(findings?.['findings'])) {
    const level = text(at(finding, 'severity', 'level')).toLowerCase() as Severity;
    if (level in counts) counts[level] += 1;
  }
  return counts;
}

export interface Report {
  reportStatus: ReportStatus;
  sarifUploadReady: boolean;
  success: boolean;
  title: string;
}

/**
 * The report status and whether the step passes, by upstream's rules.
 *
 * The step passes when reporting did not fail and the scan completed with its policy passed.
 * Reporting fails when the key was found in the outputs, or a required report (manifest,
 * findings) is missing or was rejected; a missing SARIF only makes it partial. Upstream since
 * 0.8.0 writes no coverage.json, so it is not a required report.
 */
export function decide(
  outcome: Pick<Outcome, 'scanStatus' | 'policyStatus' | 'reason'>,
  options: {
    sarifReady: boolean;
    leakClean: boolean;
    publishable: boolean;
    failOnSeverity: string;
    /** Whether the manifest and findings reports both passed validation. */
    requiredReports: boolean;
  }
): Report {
  const { scanStatus: status, policyStatus: policy } = outcome;
  if (status === 'skipped')
    return { reportStatus: 'ready', sarifUploadReady: false, success: true, title: outcome.reason };
  const reportStatus: ReportStatus =
    !options.leakClean || status !== 'completed' || !options.requiredReports
      ? 'failed'
      : options.sarifReady
        ? 'ready'
        : 'partial';
  const sarifUploadReady =
    status === 'completed' && reportStatus === 'ready' && options.publishable;
  let title: string;
  if (status !== 'completed')
    title = 'Scan could not complete. Available findings are provisional.';
  else if (reportStatus === 'failed') title = 'Scan completed, but required reporting failed.';
  else if (policy === 'failed')
    title = 'Scan completed. Findings meet the configured failure threshold.';
  else if (options.failOnSeverity === 'none')
    title = 'Scan completed. Findings are reported without failing the job.';
  else title = 'Scan completed. No findings meet the failure threshold.';
  const success = reportStatus !== 'failed' && status === 'completed' && policy === 'passed';
  return { reportStatus, sarifUploadReady, success, title };
}
