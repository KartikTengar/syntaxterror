/**
 * The vocabulary of states the interface renders.
 *
 * Every value here comes from the backend's own enumerations. The
 * interface does not invent a state, and — more importantly — it does
 * not *merge* two of them: `succeeded_no_findings` (the engine ran and
 * reported nothing) and `tool_failure` (the engine did not run) are
 * different facts and they look different.
 *
 * The rule the whole interface obeys: a missing value is not a zero, an
 * unavailable value is not a negative one, and a failed engine is never
 * green.
 */

/** The lifecycle of an analysis job. */
export const JOB_STATUSES = [
  "pending",
  "queued",
  "running",
  "cancel_requested",
  "retry_scheduled",
  "succeeded",
  "partial",
  "failed",
  "skipped",
  "cancelled",
  "timed_out",
] as const;

export type JobStatus = (typeof JOB_STATUSES)[number];

/** The lifecycle of one engine run (one engine, one artifact). */
export type EngineRunStatus = JobStatus;

/**
 * What actually happened to one engine run.
 *
 * The coarse status answers "where is it in its lifecycle"; the outcome
 * answers "what happened". `succeeded_no_findings` is only meaningful
 * when the engine really ran, and the interface never renders a failed
 * outcome as a clean one.
 */
export const ENGINE_OUTCOMES = [
  "not_started",
  "succeeded_with_findings",
  "succeeded_no_findings",
  "partial",
  "unsupported_input",
  "unsupported_capability",
  "timeout",
  "cancelled",
  "tool_unavailable",
  "tool_failure",
  "invalid_output",
  "infrastructure_failure",
] as const;

export type EngineOutcome = (typeof ENGINE_OUTCOMES)[number];

/** The states in which a job is finished. */
export const TERMINAL_JOB_STATUSES: readonly JobStatus[] = [
  "succeeded",
  "partial",
  "failed",
  "skipped",
  "cancelled",
  "timed_out",
];

export function isTerminalJobStatus(
  status: string | null | undefined,
): boolean {
  return TERMINAL_JOB_STATUSES.includes(status as JobStatus);
}

/**
 * The states a job can be in that are *not* a failure.
 *
 * The distinction matters: a `partial` analysis is not a failed one and
 * must not be presented as one, and a `skipped` one is not a clean one.
 */
export const INCOMPLETE_JOB_STATUSES: readonly JobStatus[] = [
  "partial",
  "skipped",
  "timed_out",
  "cancelled",
  "cancel_requested",
  "retry_scheduled",
];

/** How a piece of evidence came to exist. */
export type Provenance =
  | "observed"
  | "inferred"
  | "imported"
  | "synthetic"
  | "heuristic"
  | "ai_derived"
  | "unknown";

export const PROVENANCE_LABELS: Record<string, string> = {
  observed: "Observed",
  inferred: "Inferred",
  imported: "Imported",
  synthetic: "Synthetic",
  heuristic: "Heuristic",
  ai_derived: "AI-derived",
  unknown: "Unknown origin",
};

/**
 * The evidence-classification values the evidence contract defines.
 *
 * `static`, `dynamic`, `imported`, `inferred`, `heuristic` and
 * `ai_derived` are the contract's own labels; they are rendered as the
 * contract names them.
 */
export const EVIDENCE_CLASSIFICATION_LABELS: Record<string, string> = {
  static: "Static analysis",
  dynamic: "Dynamic analysis",
  imported: "Imported",
  inferred: "Inferred",
  heuristic: "Heuristic",
  ai_derived: "AI-derived",
  unknown: "Unknown",
};

/** The severities the evidence contract defines. */
export const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
  "unknown",
] as const;

export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_LABELS: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Informational",
  none: "None",
  unknown: "Unknown",
};

/** The severities, in the order they are worth. */
export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  none: 5,
  unknown: 6,
};

/** The disposition states the API accepts. */
export const DISPOSITION_STATUSES = [
  "confirmed",
  "rejected",
  "accepted_risk",
  "reopened",
] as const;

export type DispositionStatus = (typeof DISPOSITION_STATUSES)[number];

/**
 * The dispositions that have to be justified.
 *
 * The API enforces this too; the interface states it before the
 * analyst is told they were wrong.
 */
export const DISPOSITIONS_REQUIRING_A_REASON: readonly DispositionStatus[] = [
  "rejected",
  "accepted_risk",
];

export const DISPOSITION_LABELS: Record<string, string> = {
  confirmed: "Confirmed",
  rejected: "Rejected (false positive)",
  accepted_risk: "Accepted risk",
  reopened: "Reopened",
  unreviewed: "Not reviewed",
};

/**
 * A human label for a status the interface does not know.
 *
 * An unknown status is *shown*, not hidden and not mapped onto a known
 * one. Hiding it would make the interface look like it understands a
 * state it does not.
 */
export function humanise(value: string | null | undefined): string {
  if (!value) return "Unknown";
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}
