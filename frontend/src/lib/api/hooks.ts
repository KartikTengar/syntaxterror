"use client";

import * as React from "react";
import { useQuery, useQueryClient, useMutation } from "@tanstack/react-query";
import { ApiError } from "./errors";
import * as api from "./endpoints";
import type {
  AnalysisSurface,
  Artifact,
  Case,
  CaseActivity,
  Comparison,
  Disposition,
  EdgeEvidence,
  FindingGroup,
  FindingPage,
  GraphResponse,
  Health,
  IntelSnapshot,
  Job,
  Page,
  QueueStatus,
  ScoreContributionPage,
  Session,
  TimelineResponse,
  WorkerStatus,
  YaraPackList,
} from "./types";

/**
 * The query hooks.
 *
 * They exist so that a page asks for the *persisted* state of one
 * thing and gets a uniform answer: the data, whether it is loading,
 * and — when it failed — a typed error that says which of the several
 * failures it was.
 *
 * Every hook takes an `enabled` flag, so a page never fetches for an
 * identifier it does not have yet, and every hook passes React Query's
 * abort signal down, so a request that the analyst has navigated away
 * from is cancelled instead of resolving into a dead component.
 */

/* ------------------------------------------------------------------ *
 * Session
 * ------------------------------------------------------------------ */

export type SessionState =
  | { status: "loading"; session: null; error: null }
  | { status: "authenticated"; session: Session; error: null }
  | { status: "anonymous"; session: null; error: null }
  | { status: "error"; session: null; error: ApiError };

export function useSession(): SessionState & { refresh: () => void } {
  const query = useQuery({
    queryKey: ["session"],
    queryFn: async ({ signal }) => {
      const session = await api.fetchSession({ signal });
      return session;
    },
    retry: false,
    staleTime: 60_000,
  });

  const state: SessionState = React.useMemo(() => {
    if (query.isPending) {
      return { status: "loading", session: null, error: null };
    }
    if (query.error instanceof ApiError && query.error.isUnauthenticated) {
      return { status: "anonymous", session: null, error: null };
    }
    if (query.error) {
      return {
        status: "error",
        session: null,
        error:
          query.error instanceof ApiError
            ? query.error
            : new ApiError("The session could not be established.", 0),
      };
    }
    return { status: "authenticated", session: query.data, error: null };
  }, [query.isPending, query.error, query.data]);

  return { ...state, refresh: () => void query.refetch() };
}

/* ------------------------------------------------------------------ *
 * Health, queue and workers
 * ------------------------------------------------------------------ */

export function useHealth() {
  return useQuery({
    queryKey: ["health"],
    queryFn: ({ signal }) => api.fetchHealth({ signal }),
    refetchInterval: 30_000,
  });
}

export function useQueue() {
  return useQuery({
    queryKey: ["queue"],
    queryFn: ({ signal }) => api.fetchQueue({ signal }),
    refetchInterval: 15_000,
  });
}

export function useWorkers(enabled: boolean) {
  return useQuery({
    queryKey: ["workers"],
    queryFn: ({ signal }) => api.fetchWorkers({ signal }),
    enabled,
    retry: false,
  });
}

/* ------------------------------------------------------------------ *
 * Cases
 * ------------------------------------------------------------------ */

export function useCases(params: {
  limit?: number;
  offset?: number;
  include_deleted?: boolean;
}) {
  return useQuery({
    queryKey: ["cases", params],
    queryFn: ({ signal }) => api.fetchCases(params, { signal }),
    placeholderData: (previous) => previous,
  });
}

export function useCase(caseId: string | null) {
  return useQuery({
    queryKey: ["case", caseId],
    queryFn: ({ signal }) => api.fetchCase(caseId as string, { signal }),
    enabled: Boolean(caseId),
  });
}

export function useCaseActivity(caseId: string | null) {
  return useQuery({
    queryKey: ["case-activity", caseId],
    queryFn: ({ signal }) =>
      api.fetchCaseActivity(caseId as string, { signal }),
    enabled: Boolean(caseId),
  });
}

/* ------------------------------------------------------------------ *
 * Artifacts
 * ------------------------------------------------------------------ */

export function useArtifacts(
  caseId: string | null,
  params: { limit?: number; offset?: number },
) {
  return useQuery({
    queryKey: ["artifacts", caseId, params],
    queryFn: ({ signal }) =>
      api.fetchArtifacts(caseId as string, params, { signal }),
    enabled: Boolean(caseId),
    placeholderData: (previous) => previous,
  });
}

/* ------------------------------------------------------------------ *
 * Analysis
 * ------------------------------------------------------------------ */

export function useJobs(
  params: {
    case_id?: string;
    status?: string;
    limit?: number;
    offset?: number;
  },
  options: { enabled?: boolean; refetchInterval?: number } = {},
) {
  return useQuery({
    queryKey: ["jobs", params],
    queryFn: ({ signal }) => api.fetchJobs(params, { signal }),
    enabled: options.enabled ?? true,
    placeholderData: (previous) => previous,
    refetchInterval: options.refetchInterval ?? false,
  });
}

export function useJob(jobId: string | null, refetchInterval?: number) {
  return useQuery({
    queryKey: ["job", jobId],
    queryFn: ({ signal }) => api.fetchJob(jobId as string, { signal }),
    enabled: Boolean(jobId),
    refetchInterval: refetchInterval ?? false,
  });
}

export function useFindings(
  jobId: string | null,
  params: {
    engine?: string;
    severity?: string;
    limit?: number;
    offset?: number;
  },
) {
  return useQuery({
    queryKey: ["findings", jobId, params],
    queryFn: ({ signal }) =>
      api.fetchFindings(jobId as string, params, { signal }),
    enabled: Boolean(jobId),
    placeholderData: (previous) => previous,
  });
}

export function useFindingGroups(jobId: string | null) {
  return useQuery({
    queryKey: ["finding-groups", jobId],
    queryFn: ({ signal }) =>
      api.fetchFindingGroups(jobId as string, { signal }),
    enabled: Boolean(jobId),
  });
}

export function useDispositions(jobId: string | null) {
  return useQuery({
    queryKey: ["dispositions", jobId],
    queryFn: ({ signal }) => api.fetchDispositions(jobId as string, { signal }),
    enabled: Boolean(jobId),
  });
}

/* ------------------------------------------------------------------ *
 * Scoring
 * ------------------------------------------------------------------ */

export function useAnalysisSurface(caseId: string | null) {
  return useQuery({
    queryKey: ["analysis-surface", caseId],
    queryFn: ({ signal }) =>
      api.fetchAnalysisSurface(caseId as string, { signal }),
    enabled: Boolean(caseId),
  });
}

export function useScoreContributions(
  caseId: string | null,
  scoreId: string | null,
  params: { limit?: number; offset?: number },
) {
  return useQuery({
    queryKey: ["score-contributions", caseId, scoreId, params],
    queryFn: ({ signal }) =>
      api.fetchScoreContributions(caseId as string, scoreId as string, params, {
        signal,
      }),
    enabled: Boolean(caseId) && Boolean(scoreId),
    placeholderData: (previous) => previous,
  });
}

export function useComputeAnalysisSurface(caseId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (analysisRunId: string) =>
      api.computeAnalysisSurface(caseId as string, analysisRunId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["analysis-surface", caseId] });
    },
  });
}

export function useBuildGraph(caseId: string | null) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => api.buildGraph(caseId as string),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
    },
  });
}

/* ------------------------------------------------------------------ *
 * Graph, timeline, comparison
 * ------------------------------------------------------------------ */

export function useGraph(caseId: string | null) {
  return useQuery({
    queryKey: ["graph", caseId],
    queryFn: ({ signal }) => api.fetchGraph(caseId as string, {}, { signal }),
    enabled: Boolean(caseId),
  });
}

export function useEdgeEvidence(caseId: string | null, edgeId: string | null) {
  return useQuery({
    queryKey: ["edge-evidence", caseId, edgeId],
    queryFn: ({ signal }) =>
      api.fetchEdgeEvidence(edgeId as string, caseId as string, { signal }),
    enabled: Boolean(caseId) && Boolean(edgeId),
  });
}

export function useTimeline(caseId: string | null) {
  return useQuery({
    queryKey: ["timeline", caseId],
    queryFn: ({ signal }) => api.fetchTimeline(caseId as string, { signal }),
    enabled: Boolean(caseId),
  });
}

export function useComparisons(
  caseId: string | null,
  params: { limit?: number; offset?: number },
) {
  return useQuery({
    queryKey: ["comparisons", caseId, params],
    queryFn: ({ signal }) =>
      api.fetchComparisons(caseId as string, params, { signal }),
    enabled: Boolean(caseId),
    placeholderData: (previous) => previous,
  });
}

export function useComparison(
  caseId: string | null,
  comparisonId: string | null,
) {
  return useQuery({
    queryKey: ["comparison", caseId, comparisonId],
    queryFn: ({ signal }) =>
      api.fetchComparison(comparisonId as string, caseId as string, { signal }),
    enabled: Boolean(caseId) && Boolean(comparisonId),
  });
}

/* ------------------------------------------------------------------ *
 * Dynamic traces
 * ------------------------------------------------------------------ */

export function useDynamicTraceStatus(artifactId: string | null) {
  return useQuery({
    queryKey: ["dynamic-trace", artifactId],
    queryFn: ({ signal }) =>
      api.fetchDynamicTraceStatus(artifactId as string, { signal }),
    enabled: Boolean(artifactId),
    retry: false,
  });
}

/* ------------------------------------------------------------------ *
 * Reports, packages and briefs
 * ------------------------------------------------------------------ */

export function useReports(
  caseId: string | null,
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["reports", caseId, params],
    queryFn: ({ signal }) =>
      api.fetchReports(caseId as string, params, { signal }),
    enabled: Boolean(caseId),
    placeholderData: (previous) => previous,
  });
}

export function useReport(caseId: string | null, reportId: string | null) {
  return useQuery({
    queryKey: ["report", caseId, reportId],
    queryFn: ({ signal }) =>
      api.fetchReport(caseId as string, reportId as string, { signal }),
    enabled: Boolean(caseId) && Boolean(reportId),
  });
}

export function useBriefs(
  caseId: string | null,
  reportId: string | null,
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["briefs", caseId, reportId, params],
    queryFn: ({ signal }) =>
      api.fetchBriefs(caseId as string, reportId as string, params, { signal }),
    enabled: Boolean(caseId) && Boolean(reportId),
    placeholderData: (previous) => previous,
  });
}

export function useAIStatus() {
  return useQuery({
    queryKey: ["ai-status"],
    queryFn: ({ signal }) => api.fetchAIStatus({ signal }),
    staleTime: 60_000,
  });
}

/**
 * The AI capability of this deployment.
 *
 * Capability only: this query never contacts a provider, so it is safe to
 * run on every page load.
 */
export function useAIAnalystStatus() {
  return useQuery({
    queryKey: ["ai-analyst-status"],
    queryFn: ({ signal }) => api.fetchAIAnalystStatus({ signal }),
    staleTime: 60_000,
  });
}

/** The saved assessments of one case, newest first. */
export function useAssessments(
  caseId: string | null,
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["assessments", caseId, params],
    queryFn: ({ signal }) =>
      api.fetchAssessments(caseId as string, params, { signal }),
    enabled: Boolean(caseId),
    placeholderData: (previous) => previous,
  });
}

/**
 * One saved assessment, with its refusals as metadata.
 *
 * The refused statements' text is fetched only when disclosure is asked
 * for explicitly; even then it arrives inside a withheld record, never as
 * analysis output. `enabled: false` keeps the detail route untouched when
 * the list the page already holds is enough.
 */
export function useAssessment(
  caseId: string | null,
  assessmentId: string | null,
  options: { discloseWithheld?: boolean; enabled?: boolean } = {},
) {
  const { discloseWithheld = false, enabled = true } = options;
  return useQuery({
    queryKey: ["assessment", caseId, assessmentId, discloseWithheld],
    queryFn: ({ signal }) =>
      api.fetchAssessment(caseId as string, assessmentId as string, {
        signal,
        disclose_withheld: discloseWithheld,
      }),
    enabled: Boolean(caseId) && Boolean(assessmentId) && enabled,
  });
}

/* ------------------------------------------------------------------ *
 * Threat intelligence and data lifecycle (Phase 14)
 * ------------------------------------------------------------------ */

export function useIntelActiveSnapshot() {
  return useQuery({
    queryKey: ["intel-active-snapshot"],
    queryFn: ({ signal }) => api.fetchActiveIntelSnapshot({ signal }),
    staleTime: 30_000,
  });
}

export function useIntelSnapshots(
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["intel-snapshots", params],
    queryFn: ({ signal }) => api.fetchIntelSnapshots(params, { signal }),
    placeholderData: (previous) => previous,
  });
}

export function useIntelIndicators(
  snapshotId: string | null,
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["intel-indicators", snapshotId, params],
    queryFn: ({ signal }) =>
      api.fetchIntelIndicators(snapshotId as string, params, { signal }),
    enabled: Boolean(snapshotId),
    placeholderData: (previous) => previous,
  });
}

export function useIntelProviders() {
  return useQuery({
    queryKey: ["intel-providers"],
    queryFn: ({ signal }) => api.fetchIntelProviders({ signal }),
    staleTime: 30_000,
  });
}

export function useIntelMatches(caseId: string | null) {
  return useQuery({
    queryKey: ["intel-matches", caseId],
    queryFn: ({ signal }) =>
      api.fetchIntelMatches(caseId as string, { signal }),
    enabled: Boolean(caseId),
  });
}

export function useIntelQueries(
  caseId: string | null,
  params: { limit?: number; offset?: number } = {},
) {
  return useQuery({
    queryKey: ["intel-queries", caseId, params],
    queryFn: ({ signal }) =>
      api.fetchIntelQueryHistory(caseId as string, params, { signal }),
    enabled: Boolean(caseId),
    placeholderData: (previous) => previous,
  });
}

export function useYaraPacks(params: { limit?: number; offset?: number } = {}) {
  return useQuery<YaraPackList>({
    queryKey: ["yara-packs", params],
    queryFn: ({ signal }) => api.fetchYaraPacks(params, { signal }),
    placeholderData: (previous) => previous,
  });
}

export function useRetentionPreview(
  params: { limit?: number; offset?: number } = {},
  enabled = true,
) {
  return useQuery({
    queryKey: ["retention-preview", params],
    queryFn: ({ signal }) => api.fetchRetentionPreview(params, { signal }),
    enabled,
  });
}

/* ------------------------------------------------------------------ *
 * Invalidation
 * ------------------------------------------------------------------ */

/**
 * The invalidation helper.
 *
 * A mutation never updates a cached list by hand: it asks the query
 * client to re-read the persisted state. The list the analyst sees is
 * therefore always the list the API holds, and a mutation that the API
 * refused cannot leave a false success on the screen.
 */
export function useInvalidate() {
  const client = useQueryClient();
  return React.useCallback(
    (...keys: string[]) => {
      for (const key of keys) {
        void client.invalidateQueries({ queryKey: [key] });
      }
    },
    [client],
  );
}

export type {
  AnalysisSurface,
  Artifact,
  Case,
  CaseActivity,
  Comparison,
  Disposition,
  EdgeEvidence,
  FindingGroup,
  FindingPage,
  GraphResponse,
  Health,
  IntelSnapshot,
  Job,
  Page,
  QueueStatus,
  ScoreContributionPage,
  Session,
  TimelineResponse,
  WorkerStatus,
  YaraPackList,
};
