import * as React from "react";
import { Badge, type BadgeProps } from "@/components/ui/badge";
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  CircleDashed,
  CircleSlash,
  Clock,
  Loader2,
  MinusCircle,
  RotateCcw,
  TriangleAlert,
} from "lucide-react";
import {
  humanise,
  type EngineOutcome,
  type JobStatus,
  type Provenance,
  type Severity,
} from "@/lib/api/vocabulary";

/**
 * The status badge.
 *
 * It always carries three things: a shape (the icon), a colour (the
 * tint) and a **word**. A screen reader hears the word; a sighted
 * analyst sees the word too, so the colour is never the only carrier
 * of the meaning.
 */

type Tone =
  | "succeeded"
  | "partial"
  | "failed"
  | "running"
  | "pending"
  | "skipped"
  | "unknown"
  | "timeout";

const TONE_VARIANT: Record<Tone, BadgeProps["variant"]> = {
  succeeded: "statusSucceeded",
  partial: "statusPartial",
  failed: "statusFailed",
  running: "statusRunning",
  pending: "statusPending",
  skipped: "statusSkipped",
  unknown: "statusUnknown",
  timeout: "statusTimeout",
};

const TONE_ICON: Record<Tone, React.ComponentType<{ className?: string }>> = {
  succeeded: CheckCircle2,
  partial: TriangleAlert,
  failed: AlertTriangle,
  running: Loader2,
  pending: CircleDashed,
  skipped: MinusCircle,
  unknown: CircleSlash,
  timeout: Clock,
};

/** The tone of a job status. */
export function jobStatusTone(status: string): Tone {
  switch (status) {
    case "succeeded":
      return "succeeded";
    case "partial":
      return "partial";
    case "failed":
      return "failed";
    case "running":
      return "running";
    case "cancel_requested":
    case "retry_scheduled":
      return "partial";
    case "queued":
    case "pending":
      return "pending";
    case "skipped":
      return "skipped";
    case "cancelled":
      return "skipped";
    case "timed_out":
      return "timeout";
    default:
      return "unknown";
  }
}

/**
 * The tone of an engine *outcome*.
 *
 * The outcome is finer than the status, and the difference is the whole
 * point: `succeeded_no_findings` and `tool_failure` are both terminal,
 * and only one of them means the engine worked.
 */
export function engineOutcomeTone(outcome: string): Tone {
  switch (outcome) {
    case "succeeded_with_findings":
    case "succeeded_no_findings":
      return "succeeded";
    case "partial":
      return "partial";
    case "timeout":
      return "timeout";
    case "unsupported_input":
    case "unsupported_capability":
    case "tool_unavailable":
      return "skipped";
    case "tool_failure":
    case "invalid_output":
    case "infrastructure_failure":
      return "failed";
    case "cancelled":
      return "skipped";
    case "not_started":
      return "pending";
    default:
      return "unknown";
  }
}

export interface StatusBadgeProps {
  status: string;
  label?: string;
  tone?: Tone;
  className?: string;
}

/** A badge for a job or engine-run status. */
export function StatusBadge({
  status,
  label,
  tone,
  className,
}: StatusBadgeProps) {
  const resolved = tone ?? jobStatusTone(status);
  const Icon = TONE_ICON[resolved];
  return (
    <Badge variant={TONE_VARIANT[resolved]} className={className}>
      <Icon
        className={resolved === "running" ? "h-3 w-3 animate-spin" : "h-3 w-3"}
        aria-hidden="true"
      />
      {label ?? humanise(status)}
    </Badge>
  );
}

/** A badge for an engine outcome. */
export function OutcomeBadge({
  outcome,
  className,
}: {
  outcome: string;
  className?: string;
}) {
  const tone = engineOutcomeTone(outcome);
  const Icon = TONE_ICON[tone];
  return (
    <Badge variant={TONE_VARIANT[tone]} className={className}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {humanise(outcome)}
    </Badge>
  );
}

const SEVERITY_VARIANT: Record<string, BadgeProps["variant"]> = {
  critical: "severityCritical",
  high: "severityHigh",
  medium: "severityMedium",
  low: "severityLow",
  info: "severityInfo",
  none: "severityNone",
  unknown: "severityNone",
};

/**
 * The severity badge.
 *
 * A severity the interface does not know is rendered as "Unknown" — a
 * severity is never silently downgraded to "none" and never rounded up
 * to "medium" to look tidy.
 */
export function SeverityBadge({
  severity,
  label,
  className,
}: {
  severity: string | null | undefined;
  label?: string;
  className?: string;
}) {
  const key = (severity ?? "unknown").toLowerCase();
  return (
    <Badge
      variant={SEVERITY_VARIANT[key] ?? "severityNone"}
      className={className}
    >
      {label ?? humanise(key)}
    </Badge>
  );
}

const PROVENANCE_VARIANT: Record<string, BadgeProps["variant"]> = {
  observed: "provenanceObserved",
  inferred: "provenanceInferred",
  imported: "provenanceImported",
  synthetic: "provenanceSynthetic",
  heuristic: "provenanceHeuristic",
};

/**
 * The provenance badge.
 *
 * It names *how the evidence came to exist*, which is what decides how
 * much weight it can carry. A synthetic trace is not an imported trace
 * is not an observed one.
 */
export function ProvenanceBadge({
  provenance,
  label,
  className,
}: {
  provenance: Provenance | string | null | undefined;
  label?: string;
  className?: string;
}) {
  const key = (provenance ?? "unknown").toLowerCase();
  return (
    <Badge variant={PROVENANCE_VARIANT[key] ?? "neutral"} className={className}>
      {label ?? humanise(key)}
    </Badge>
  );
}

/**
 * A badge for a cancellation that was asked for but has not happened.
 *
 * The backend distinguishes "cancellation requested" from "cancelled",
 * and the interface does too: showing a cancelled job as cancelled
 * would claim a state the engine has not reached.
 */
export function CancelRequestedBadge({ className }: { className?: string }) {
  return (
    <Badge variant="statusPartial" className={className}>
      <RotateCcw className="h-3 w-3" aria-hidden="true" />
      Cancellation requested
    </Badge>
  );
}

/**
 * A badge for something that is not applicable at all.
 *
 * It is used where the backend says "not applicable" — not as a softer
 * form of failure.
 */
export function NotApplicableBadge({
  label = "Not applicable",
  className,
}: {
  label?: string;
  className?: string;
}) {
  return (
    <Badge variant="neutral" className={className}>
      <Ban className="h-3 w-3" aria-hidden="true" />
      {label}
    </Badge>
  );
}

export type { JobStatus, EngineOutcome, Severity };
