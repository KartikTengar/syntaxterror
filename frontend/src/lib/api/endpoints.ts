import {
  apiGet,
  apiPatch,
  apiPost,
  apiUpload,
  downloadUrl,
  type RequestOptions,
} from "./client";
import type {
  AIAnalystStatus,
  AIHealth,
  AIStatus,
  AnalysisSurface,
  Artifact,
  ArtifactVerification,
  Assessment,
  AssessmentListResponse,
  Brief,
  BriefListResponse,
  Case,
  CaseActivity,
  Comparison,
  Coverage,
  Disposition,
  DynamicTraceStatus,
  EdgeEvidence,
  EvidencePackage,
  Finding,
  FindingGroup,
  FindingPage,
  GraphResponse,
  Health,
  IntelCachePurge,
  IntelIndicator,
  IntelIndicatorList,
  IntelLookup,
  IntelMatch,
  IntelMatches,
  IntelProvider,
  IntelProviderList,
  IntelQuery,
  IntelQueryList,
  IntelSnapshot,
  IntelSnapshotImport,
  IntelSnapshotList,
  Job,
  JobCreateRequest,
  Opacity,
  PackageVerification,
  Page,
  QueueStatus,
  Report,
  ReportListResponse,
  RetentionCandidate,
  RetentionPreview,
  RetentionRun,
  ScoreContribution,
  ScoreContributionPage,
  Session,
  TriageScore,
  TimelineResponse,
  WorkerStatus,
  YaraPack,
  YaraPackCreate,
  YaraPackDetail,
  YaraPackList,
} from "./types";

/**
 * The API's endpoints, typed.
 *
 * Every function here names one real route of the published contract.
 * There is no route invented for the interface's convenience, and there
 * is no "client-side" endpoint that fabricates a result.
 */

/* ------------------------------------------------------------------ *
 * Session and health
 * ------------------------------------------------------------------ */

/** Who the API believes the caller is. */
export function fetchSession(options?: RequestOptions): Promise<Session> {
  return apiGet<Session>("/session", options);
}

/** The health of the API and of the services it depends on. */
export function fetchHealth(options?: RequestOptions): Promise<Health> {
  return apiGet<Health>("/health", options);
}

/* ------------------------------------------------------------------ *
 * Cases
 * ------------------------------------------------------------------ */

export function fetchCases(
  query: { limit?: number; offset?: number; include_deleted?: boolean } = {},
  options?: RequestOptions,
): Promise<Page<Case>> {
  return apiGet<Page<Case>>("/cases", { ...options, query });
}

export function fetchCase(
  caseId: string,
  options?: RequestOptions,
): Promise<Case> {
  return apiGet<Case>(`/cases/${encodeURIComponent(caseId)}`, options);
}

export function createCase(
  body: {
    name: string;
    description?: string | null;
    retention_policy?: string | null;
    legal_hold?: boolean;
    tags?: string[];
  },
  options?: RequestOptions,
): Promise<Case> {
  return apiPost<Case>("/cases", body, options);
}

export function fetchCaseActivity(
  caseId: string,
  options?: RequestOptions,
): Promise<CaseActivity[]> {
  return apiGet<CaseActivity[]>(
    `/cases/${encodeURIComponent(caseId)}/activity`,
    options,
  );
}

/* ------------------------------------------------------------------ *
 * Artifacts
 * ------------------------------------------------------------------ */

export function fetchArtifacts(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<Page<Artifact>> {
  return apiGet<Page<Artifact>>("/artifacts", {
    ...options,
    query: { ...query, case_id: caseId },
  });
}

export function fetchArtifact(
  artifactId: string,
  options?: RequestOptions,
): Promise<Artifact> {
  return apiGet<Artifact>(
    `/artifacts/${encodeURIComponent(artifactId)}`,
    options,
  );
}

export function uploadArtifact(
  caseId: string,
  file: File,
  options: {
    signal?: AbortSignal;
    onProgress?: (progress: { loaded: number; total: number | null }) => void;
  } = {},
): Promise<Artifact> {
  return apiUpload<Artifact>("/artifacts/upload", file, {
    ...options,
    query: { case_id: caseId },
  });
}

/**
 * Verify an artifact's integrity.
 *
 * The verification is a *server-side* operation: the client asks the
 * API to re-read the stored bytes and compare them with the recorded
 * digest. The client never concludes "verified" from displaying a hash
 * it was given.
 */
export function verifyArtifact(
  artifactId: string,
  options?: RequestOptions,
): Promise<ArtifactVerification> {
  return apiGet<ArtifactVerification>(
    `/artifacts/${encodeURIComponent(artifactId)}/verify`,
    options,
  );
}

/** The download route of an artifact. */
export function artifactDownloadUrl(artifactId: string): string {
  return downloadUrl(`/artifacts/${encodeURIComponent(artifactId)}/download`);
}

/* ------------------------------------------------------------------ *
 * Analysis
 * ------------------------------------------------------------------ */

export function fetchJobs(
  query: {
    case_id?: string;
    status?: string;
    limit?: number;
    offset?: number;
  } = {},
  options?: RequestOptions,
): Promise<Page<Job>> {
  return apiGet<Page<Job>>("/analysis/jobs", { ...options, query });
}

export function fetchJob(
  jobId: string,
  options?: RequestOptions,
): Promise<Job> {
  return apiGet<Job>(`/analysis/jobs/${encodeURIComponent(jobId)}`, options);
}

export function createJob(
  body: JobCreateRequest,
  options?: RequestOptions,
): Promise<Job> {
  return apiPost<Job>("/analysis/jobs", body, options);
}

export function cancelJob(
  jobId: string,
  reason?: string,
  options?: RequestOptions,
): Promise<Job> {
  return apiPost<Job>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/cancel`,
    reason ? { reason } : undefined,
    options,
  );
}

export function retryJob(
  jobId: string,
  options?: RequestOptions,
): Promise<Job> {
  return apiPost<Job>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/retry`,
    undefined,
    options,
  );
}

export function fetchFindings(
  jobId: string,
  query: {
    engine?: string;
    severity?: string;
    normalizer_version?: string;
    limit?: number;
    offset?: number;
  } = {},
  options?: RequestOptions,
): Promise<FindingPage> {
  return apiGet<FindingPage>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/findings`,
    { ...options, query },
  );
}

export function fetchFindingGroups(
  jobId: string,
  options?: RequestOptions,
): Promise<Page<FindingGroup>> {
  return apiGet<Page<FindingGroup>>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/finding-groups`,
    options,
  );
}

export function fetchDispositions(
  jobId: string,
  options?: RequestOptions,
): Promise<Disposition[]> {
  return apiGet<Disposition[]>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/dispositions`,
    options,
  );
}

/**
 * Record the analyst's conclusion about one finding.
 *
 * The finding itself is not modified: the decision is a record beside
 * the observation.
 */
export function disposeFinding(
  jobId: string,
  findingId: string,
  body: { status: string; note?: string | null; reason?: string | null },
  options?: RequestOptions,
): Promise<Disposition> {
  return apiPost<Disposition>(
    `/analysis/jobs/${encodeURIComponent(jobId)}/findings/${encodeURIComponent(
      findingId,
    )}/disposition`,
    body,
    options,
  );
}

/* ------------------------------------------------------------------ *
 * Queue and workers
 * ------------------------------------------------------------------ */

export function fetchQueue(options?: RequestOptions): Promise<QueueStatus> {
  return apiGet<QueueStatus>("/analysis/queue", options);
}

export function fetchWorkers(
  options?: RequestOptions,
): Promise<WorkerStatus[]> {
  return apiGet<WorkerStatus[]>("/analysis/workers", options);
}

/* ------------------------------------------------------------------ *
 * Scoring: priority, opacity, coverage
 * ------------------------------------------------------------------ */

export function fetchAnalysisSurface(
  caseId: string,
  options?: RequestOptions,
): Promise<AnalysisSurface> {
  return apiGet<AnalysisSurface>(
    `/scoring/cases/${encodeURIComponent(caseId)}`,
    options,
  );
}

export function fetchScoreContributions(
  caseId: string,
  scoreId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<ScoreContributionPage> {
  return apiGet<ScoreContributionPage>(
    `/scoring/cases/${encodeURIComponent(caseId)}/scores/${encodeURIComponent(
      scoreId,
    )}/contributions`,
    { ...options, query },
  );
}

export function computeAnalysisSurface(
  caseId: string,
  analysisRunId: string,
  options?: RequestOptions,
): Promise<AnalysisSurface> {
  return apiPost<AnalysisSurface>(
    `/scoring/cases/${encodeURIComponent(caseId)}/compute`,
    { analysis_run_id: analysisRunId },
    options,
  );
}

export function buildGraph(
  caseId: string,
  options?: RequestOptions,
): Promise<GraphResponse> {
  return apiPost<GraphResponse>(
    `/graph/cases/${encodeURIComponent(caseId)}/build`,
    {},
    options,
  );
}

/* ------------------------------------------------------------------ *
 * Graph, timeline and comparison
 * ------------------------------------------------------------------ */

export function fetchGraph(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<GraphResponse> {
  return apiGet<GraphResponse>(`/graph/cases/${encodeURIComponent(caseId)}`, {
    ...options,
    query,
  });
}

export function fetchEdges(
  caseId: string,
  query: { edge_type?: string; limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<Page<import("./types").GraphEdge>> {
  return apiGet<Page<import("./types").GraphEdge>>(
    `/graph/cases/${encodeURIComponent(caseId)}/edges`,
    { ...options, query },
  );
}

export function fetchEdgeEvidence(
  edgeId: string,
  caseId: string,
  options?: RequestOptions,
): Promise<EdgeEvidence> {
  return apiGet<EdgeEvidence>(
    `/graph/edges/${encodeURIComponent(edgeId)}/evidence`,
    { ...options, query: { case_id: caseId } },
  );
}

export function fetchTimeline(
  caseId: string,
  options?: RequestOptions,
): Promise<TimelineResponse> {
  return apiGet<TimelineResponse>(
    `/graph/cases/${encodeURIComponent(caseId)}/timeline`,
    options,
  );
}

export function fetchComparisons(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<Page<Comparison>> {
  // Use the case-scoped route. The collection route `/comparisons/` is
  // normalised by the frontend host (trailing slash removed) and then
  // redirected by FastAPI, and the proxy does not forward that redirect.
  return apiGet<Page<Comparison>>(
    `/comparisons/cases/${encodeURIComponent(caseId)}`,
    { ...options, query },
  );
}

export function fetchComparison(
  comparisonId: string,
  caseId: string,
  options?: RequestOptions,
): Promise<Comparison> {
  return apiGet<Comparison>(
    `/comparisons/${encodeURIComponent(comparisonId)}`,
    { ...options, query: { case_id: caseId } },
  );
}

/* ------------------------------------------------------------------ *
 * Reports, evidence packages and briefs
 * ------------------------------------------------------------------ */

export function fetchReports(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<ReportListResponse> {
  return apiGet<ReportListResponse>(
    `/reports/cases/${encodeURIComponent(caseId)}`,
    { ...options, query },
  );
}

export function generateReport(
  caseId: string,
  analysisRunId: string,
  options?: RequestOptions,
): Promise<Report> {
  return apiPost<Report>(
    `/reports/cases/${encodeURIComponent(caseId)}/generate`,
    { analysis_run_id: analysisRunId },
    options,
  );
}

export function fetchReport(
  caseId: string,
  reportId: string,
  options?: RequestOptions,
): Promise<Report> {
  return apiGet<Report>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}`,
    options,
  );
}

export function reportPdfUrl(caseId: string, reportId: string): string {
  return downloadUrl(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/pdf`,
  );
}

export function createReportPackage(
  caseId: string,
  reportId: string,
  options?: RequestOptions,
): Promise<EvidencePackage> {
  return apiPost<EvidencePackage>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/package`,
    undefined,
    options,
  );
}

export function reportPackageDownloadUrl(
  caseId: string,
  reportId: string,
): string {
  return downloadUrl(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/package/download`,
  );
}

export function verifyReportPackage(
  caseId: string,
  reportId: string,
  options?: RequestOptions,
): Promise<PackageVerification> {
  return apiPost<PackageVerification>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/package/verify`,
    undefined,
    options,
  );
}

export function fetchBriefs(
  caseId: string,
  reportId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<BriefListResponse> {
  return apiGet<BriefListResponse>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/briefs`,
    { ...options, query },
  );
}

export function generateBrief(
  caseId: string,
  reportId: string,
  body: {
    provider?: string | null;
    consent?: boolean;
    consent_reference?: string | null;
  },
  options?: RequestOptions,
): Promise<Brief> {
  return apiPost<Brief>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/briefs`,
    body,
    options,
  );
}

export function fetchBrief(
  caseId: string,
  reportId: string,
  briefId: string,
  options?: RequestOptions,
): Promise<Brief> {
  return apiGet<Brief>(
    `/reports/cases/${encodeURIComponent(caseId)}/${encodeURIComponent(
      reportId,
    )}/briefs/${encodeURIComponent(briefId)}`,
    options,
  );
}

export function fetchAIStatus(options?: RequestOptions): Promise<AIStatus> {
  return apiGet<AIStatus>("/reports/ai/status", options);
}

/* ------------------------------------------------------------------ *
 * AI analyst: capability, one probe, one assessment (Phase 15)
 * ------------------------------------------------------------------ */

/**
 * What this deployment can do with AI.
 *
 * Never contacts a provider: loading a page must not become a network
 * call or a bill.
 */
export function fetchAIAnalystStatus(
  options?: RequestOptions,
): Promise<AIAnalystStatus> {
  return apiGet<AIAnalystStatus>("/ai/status", options);
}

/**
 * Probe the configured provider once.
 *
 * A non-local endpoint needs this call's own consent and a reference; a
 * local one needs neither. Consent is per call and never sticky.
 */
export function probeAIHealth(
  body: {
    consent?: boolean;
    consent_reference?: string | null;
    force?: boolean;
  } = {},
  options?: RequestOptions,
): Promise<AIHealth> {
  return apiPost<AIHealth>("/ai/health", body, options);
}

/** Generate one provenance-labelled assessment for a case. */
export function generateAssessment(
  caseId: string,
  body: {
    report_id?: string | null;
    provider?: string | null;
    consent?: boolean;
    consent_reference?: string | null;
  } = {},
  options?: RequestOptions,
): Promise<Assessment> {
  return apiPost<Assessment>(
    `/cases/${encodeURIComponent(caseId)}/ai/assessments`,
    body,
    options,
  );
}

/** The saved assessments of one case, newest first. */
export function fetchAssessments(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<AssessmentListResponse> {
  return apiGet<AssessmentListResponse>(
    `/cases/${encodeURIComponent(caseId)}/ai/assessments`,
    { ...options, query },
  );
}

/**
 * One saved assessment.
 *
 * Withheld statements come back as metadata (reason, what it claimed, what
 * it cited) unless disclosure is explicitly requested.
 */
export function fetchAssessment(
  caseId: string,
  assessmentId: string,
  options?: RequestOptions & { disclose_withheld?: boolean },
): Promise<Assessment> {
  const { disclose_withheld, ...rest } = options ?? {};
  return apiGet<Assessment>(
    `/cases/${encodeURIComponent(caseId)}/ai/assessments/${encodeURIComponent(
      assessmentId,
    )}`,
    { ...rest, query: { disclose_withheld } },
  );
}

/* ------------------------------------------------------------------ *
 * Dynamic traces
 * ------------------------------------------------------------------ */

export function fetchDynamicTraceStatus(
  artifactId: string,
  options?: RequestOptions,
): Promise<DynamicTraceStatus> {
  return apiGet<DynamicTraceStatus>(
    `/dynamic-traces/artifacts/${encodeURIComponent(artifactId)}`,
    options,
  );
}

export type {
  AIAnalystStatus,
  AIHealth,
  AIStatus,
  AnalysisSurface,
  Artifact,
  ArtifactVerification,
  Assessment,
  AssessmentListResponse,
  Brief,
  BriefListResponse,
  Case,
  CaseActivity,
  Comparison,
  Coverage,
  Disposition,
  DynamicTraceStatus,
  EdgeEvidence,
  EvidencePackage,
  Finding,
  FindingGroup,
  FindingPage,
  GraphResponse,
  Health,
  IntelCachePurge,
  IntelIndicator,
  IntelIndicatorList,
  IntelLookup,
  IntelMatch,
  IntelMatches,
  IntelProvider,
  IntelProviderList,
  IntelQuery,
  IntelQueryList,
  IntelSnapshot,
  IntelSnapshotImport,
  IntelSnapshotList,
  Job,
  Opacity,
  PackageVerification,
  Page,
  QueueStatus,
  Report,
  ReportListResponse,
  RetentionCandidate,
  RetentionPreview,
  RetentionRun,
  ScoreContribution,
  ScoreContributionPage,
  Session,
  TriageScore,
  TimelineResponse,
  WorkerStatus,
  YaraPack,
  YaraPackCreate,
  YaraPackDetail,
  YaraPackList,
};

/* ------------------------------------------------------------------ *
 * Threat intelligence and data lifecycle (Phase 14)
 * ------------------------------------------------------------------ */

export function fetchIntelSnapshots(
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<IntelSnapshotList> {
  return apiGet<IntelSnapshotList>("/intel/snapshots", {
    ...options,
    query,
  });
}

export function fetchActiveIntelSnapshot(
  options?: RequestOptions,
): Promise<IntelSnapshot | null> {
  return apiGet<IntelSnapshot | null>("/intel/snapshots/active", options);
}

export function importIntelSnapshot(
  file: File,
  metadata: {
    name: string;
    source: string;
    source_version: string;
    license: string;
    redistribution_notes: string;
    expected_sha256?: string;
    activate?: boolean;
  },
  options?: RequestOptions,
): Promise<IntelSnapshotImport> {
  const form = new FormData();
  form.append("file", file, file.name);
  form.append("name", metadata.name);
  form.append("source", metadata.source);
  form.append("source_version", metadata.source_version);
  form.append("license", metadata.license);
  form.append("redistribution_notes", metadata.redistribution_notes);
  if (metadata.expected_sha256?.trim()) {
    form.append("expected_sha256", metadata.expected_sha256.trim());
  }
  if (metadata.activate) form.append("activate", "true");
  return apiPost<IntelSnapshotImport>("/intel/snapshots/import", form, options);
}

export function activateIntelSnapshot(
  snapshotId: string,
  options?: RequestOptions,
): Promise<IntelSnapshot> {
  return apiPost<IntelSnapshot>(
    `/intel/snapshots/${encodeURIComponent(snapshotId)}/activate`,
    undefined,
    options,
  );
}

export function fetchIntelIndicators(
  snapshotId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<IntelIndicatorList> {
  return apiGet<IntelIndicatorList>(
    `/intel/snapshots/${encodeURIComponent(snapshotId)}/indicators`,
    { ...options, query },
  );
}

export function fetchIntelProviders(
  options?: RequestOptions,
): Promise<IntelProviderList> {
  return apiGet<IntelProviderList>("/intel/providers", options);
}

export function updateIntelProvider(
  provider: string,
  body: { enabled: boolean; terms_accepted?: boolean },
  options?: RequestOptions,
): Promise<IntelProvider> {
  return apiPatch<IntelProvider>(
    `/intel/providers/${encodeURIComponent(provider)}`,
    body,
    options,
  );
}

export function lookupIntelIndicator(
  caseId: string,
  body: {
    provider: string;
    query_type: string;
    value: string;
    consent: boolean;
    consent_reference?: string | null;
  },
  options?: RequestOptions,
): Promise<IntelLookup> {
  return apiPost<IntelLookup>(
    `/cases/${encodeURIComponent(caseId)}/intel/lookup`,
    body,
    options,
  );
}

export function fetchIntelMatches(
  caseId: string,
  options?: RequestOptions,
): Promise<IntelMatches> {
  return apiGet<IntelMatches>(
    `/cases/${encodeURIComponent(caseId)}/intel/matches`,
    options,
  );
}

export function fetchIntelQueryHistory(
  caseId: string,
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<IntelQueryList> {
  return apiGet<IntelQueryList>(
    `/cases/${encodeURIComponent(caseId)}/intel/queries`,
    { ...options, query },
  );
}

export function purgeIntelCache(
  caseId: string,
  reason: string,
  options?: RequestOptions,
): Promise<IntelCachePurge> {
  return apiPost<IntelCachePurge>(
    `/cases/${encodeURIComponent(caseId)}/intel/cache/purge`,
    { reason },
    options,
  );
}

export function intelExportUrl(caseId: string): string {
  return downloadUrl(`/cases/${encodeURIComponent(caseId)}/intel/export`);
}

/**
 * A STIX 2.1 bundle of the case's advisory matches and YARA observations.
 *
 * The route is separate from the JSON export so a consumer can opt into the
 * interoperability profile without confusing it with a full evidence package.
 */
export function intelStixExportUrl(caseId: string): string {
  return downloadUrl(`/cases/${encodeURIComponent(caseId)}/intel/export.stix`);
}

/**
 * A complete snapshot export. The API restricts this to administrators
 * because it redistributes the licensed snapshot.
 */
export function snapshotStixExportUrl(snapshotId: string): string {
  return downloadUrl(
    `/intel/snapshots/${encodeURIComponent(snapshotId)}/export.stix`,
  );
}

export function fetchYaraPacks(
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<YaraPackList> {
  return apiGet<YaraPackList>("/intel/yara/packs", { ...options, query });
}

export function createYaraPack(
  body: {
    name: string;
    version: string;
    source: string;
    license: string;
    rules_text: string;
  },
  options?: RequestOptions,
): Promise<YaraPackCreate> {
  return apiPost<YaraPackCreate>("/intel/yara/packs", body, options);
}

export function fetchYaraPack(
  packId: string,
  options?: RequestOptions,
): Promise<YaraPackDetail> {
  return apiGet<YaraPackDetail>(
    `/intel/yara/packs/${encodeURIComponent(packId)}`,
    options,
  );
}

export function activateYaraPack(
  packId: string,
  options?: RequestOptions,
): Promise<YaraPack> {
  return apiPost<YaraPack>(
    `/intel/yara/packs/${encodeURIComponent(packId)}/activate`,
    undefined,
    options,
  );
}

export function fetchRetentionPreview(
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<RetentionPreview> {
  return apiGet<RetentionPreview>("/retention/preview", {
    ...options,
    query,
  });
}

export function runRetention(
  query: { limit?: number; offset?: number } = {},
  options?: RequestOptions,
): Promise<RetentionRun> {
  return apiPost<RetentionRun>("/retention/run", undefined, {
    ...options,
    query,
  });
}
