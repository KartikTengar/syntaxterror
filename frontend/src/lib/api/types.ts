/**
 * The typed models of the DroidTrace API.
 *
 * These mirror the published OpenAPI contract
 * (`shared/api-contracts/openapi-v1.json`). A field that the API does
 * not send is typed as `| null` rather than as optional, because the
 * difference matters: `null` is a value the API sent and the interface
 * has to render, and a missing field is a contract break.
 *
 * The contract test (`src/lib/api/contract.test.ts`) compares these
 * declarations with the published document, so a route whose response
 * changed cannot silently drift away from the client.
 */

/** A page of results, with the API's pagination contract. */
export interface Page<T> {
  total: number;
  limit: number;
  offset: number;
  items: T[];
}

/** The error envelope every failure uses. */
export interface ApiErrorBody {
  code: string;
  message: string;
  detail: string;
  correlation_id: string;
  retryable: boolean;
  details: { location: string; message: string; value: string | null }[];
}

/** Who the API believes the caller is. */
export interface Session {
  user_id: string;
  roles: string[];
  auth_method: string;
  authenticated: boolean;
  permitted_actions: string[];
  deployment: "local" | "hosted" | string;
  /** The largest artifact the deployment accepts, in bytes. */
  max_upload_bytes: number;
  /** The engines the deployment will accept a request for. */
  analysis_engines: string[];
  /** The engines this deployment can really run, with their versions. */
  analysis_engine_catalogue: Record<string, string>;
}

/** A case. */
export interface Case {
  id: string;
  name: string;
  description: string | null;
  retention_policy: string | null;
  legal_hold: boolean;
  tags: string[];
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
  created_by: string;
}

/** One recorded event in a case's history. */
export interface CaseActivity {
  id: string;
  action: string;
  actor: string;
  at: string;
  details: Record<string, unknown>;
}

/** An artifact. */
export interface Artifact {
  id: string;
  case_id: string;
  object_id: string;
  sha256: string;
  size_bytes: number;
  mime_type: string | null;
  original_filename: string;
  source: string;
  status: string;
  acquired_at: string;
  acquired_by: string;
  parent_object_id: string | null;
  transform: string | null;
  validation_warnings: string[];
  storage_backend: string;
}

/** The result of an integrity verification. */
export interface ArtifactVerification {
  verified: boolean;
  sha256: string;
  expected_sha256: string | null;
  matches: boolean;
  detail: string;
}

/** One engine run (one engine, one artifact). */
export interface EngineRun {
  id: string;
  engine: string;
  engine_version: string;
  ruleset_version: string | null;
  config_digest: string;
  status: string;
  outcome: string;
  error_category: string;
  error_detail: string | null;
  errors: string[];
  attempts: number;
  max_attempts: number;
  priority: number;
  timeout_seconds: number;
  worker_id: string | null;
  started_at: string | null;
  completed_at: string | null;
  lease_expires_at: string | null;
  last_heartbeat_at: string | null;
  cancel_requested_at: string | null;
  findings_count: number;
  raw_output_object_id: string | null;
  raw_output_sha256: string | null;
  normalizer_version: string | null;
  adapter_version: string | null;
  tool_version: string | null;
  tool_digest: string | null;
  raw_output_format: string | null;
  input_type: string | null;
  skipped_reasons: string[];
  coverage: Record<string, unknown>;
  analysis_completed: boolean;
}

/** An analysis job. */
export interface Job {
  id: string;
  case_id: string;
  artifact_id: string;
  status: string;
  tasks: EngineRun[];
  analysis_completed: boolean;
  cancel_reason: string | null;
  cancel_requested_at: string | null;
  completed_at: string | null;
  config_digests: Record<string, unknown>;
  coverage: Record<string, unknown>;
  engine_versions: Record<string, unknown>;
  ruleset_versions: Record<string, unknown>;
  requested_by: string | null;
  retry_count: number;
  started_at: string | null;
  idempotency_key: string | null;
}

/** Where in the artifact an observation was made. */
export interface SourceLocation {
  type:
    | "manifest_element"
    | "resource_path"
    | "dex_class"
    | "dex_method"
    | "dex_offset"
    | "native_symbol"
    | "archive_member"
    | "certificate"
    | "string"
    | "package_metadata"
    | "unknown";
  path: string | null;
  line: number | null;
  offset: number | null;
  index: number | null;
  symbol: string | null;
  element: string | null;
  attribute: string | null;
  class_name: string | null;
  method_name: string | null;
  method_descriptor: string | null;
  archive_member: string | null;
  unavailable_reason: string | null;
}

/** A reference to the evidence behind a finding. */
export interface EvidenceRef {
  type: string;
  identifier: string;
  location: SourceLocation | null;
  description: string | null;
  raw_output_object_id: string | null;
  raw_output_sha256: string | null;
  data: Record<string, unknown>;
}

/** A normalized finding. */
export interface Finding {
  id: string;
  finding_id: string;
  title: string;
  description: string | null;
  category: string;
  severity: string;
  native_severity: string | null;
  native_score: number | null;
  confidence: number | null;
  engine: string;
  engine_version: string;
  rule_id: string;
  rule_title: string | null;
  rule_version: string | null;
  ruleset_version: string | null;
  contract_version: string;
  normalizer_version: string;
  issue_key: string;
  evidence: EvidenceRef[];
  evidence_classification: string;
  evidence_strength: string;
  source_artifact_sha256: string;
  source_location: SourceLocation | null;
  observed_at: string;
  provenance: Record<string, unknown>;
  raw_output_object_id: string | null;
  raw_output_sha256: string | null;
  remediation: string | null;
  mitre_attack: string[];
  tags: string[];
  triage_status: string;
}

/** A page of findings. */
export interface FindingPage {
  job_id: string;
  contract_version: string;
  normalizer_version: string;
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
}

/** A member of a finding group. */
export interface FindingGroupMember {
  finding_id: string;
  engine: string;
  relation: string;
  independently_conclusive: boolean;
}

/** A group of findings that describe one issue. */
export interface FindingGroup {
  group_id: string;
  issue_key: string;
  kind: string;
  primary_finding_id: string;
  member_count: number;
  distinct_engines: string[];
  constitutes_confirmation: boolean;
  members: FindingGroupMember[];
}

/** One recorded disposition. */
export interface Disposition {
  id: string;
  finding_id: string;
  status: string;
  previous_status: string | null;
  note: string | null;
  reason: string | null;
  actor: string;
  created_at: string;
}

/** The health of the API's dependencies. */
export interface Health {
  status: string;
  version: string;
  services: Record<string, string>;
}

/** The queue's state. */
export interface QueueStatus {
  queue_reachable: boolean;
  queue_depth: number;
  depth_by_band: Record<string, number>;
  oldest_waiting_seconds: number | null;
  counts_by_status: Record<string, number>;
  active_jobs: number;
  failed_jobs: number;
  timed_out_jobs: number;
  stale_tasks: number;
  workers: WorkerStatus[];
}

/** One analysis worker. */
export interface WorkerStatus {
  worker_id: string;
  hostname: string | null;
  version: string | null;
  concurrency: number;
  jobs_completed: number;
  jobs_failed: number;
  current_engine_run_id: string | null;
  started_at: string | null;
  last_seen_at: string;
  last_seen_seconds_ago: number;
  stale: boolean;
  /** True while the worker finishes in-flight work after SIGTERM. */
  draining: boolean;
}

/** A graph node. */
export interface GraphNode {
  id: string;
  node_type: string;
  label: string;
  artifact_id: string | null;
  analysis_run_id: string | null;
  engine_run_id: string | null;
  finding_id: string | null;
  indicator_type: string | null;
  indicator_digest: string | null;
  attributes: Record<string, unknown>;
  evidence: EvidenceLocation[];
}

/** Where an indicator was observed. */
export interface EvidenceLocation {
  finding_id: string;
  engine_run_id: string | null;
  artifact_id: string | null;
  artifact_sha256: string;
  rule_id: string;
  engine: string;
  ruleset_version: string | null;
  evidence_identifier: string;
  original_value: string;
}

/** A graph edge. */
export interface GraphEdge {
  id: string;
  edge_type: string;
  relationship_class: string;
  match_method: string;
  normalizer_version: string;
  source_node_key: string;
  target_node_key: string;
  supporting_finding_ids: string[];
  supporting_artifact_sha256: string[];
  policy_id: string | null;
  policy_rationale: string | null;
  caveats: string[];
}

/** The graph snapshot of a case. */
export interface GraphSnapshot {
  id: string;
  case_id: string;
  graph_schema_version: string;
  indicator_normalizer_version: string;
  input_digest: string;
  policy_digest: string;
  node_count: number;
  edge_count: number;
  warnings: string[];
}

/** The graph of a case. */
export interface GraphResponse {
  snapshot: GraphSnapshot | null;
  nodes: Page<GraphNode>;
  edges: Page<GraphEdge>;
  normalizer_version: string;
  schema_version: string;
}

/** The evidence behind one graph edge. */
export interface EdgeEvidence {
  edge: GraphEdge;
  source_node: GraphNode | null;
  target_node: GraphNode | null;
  observations: EvidenceLocation[];
}

/** One entry of the dynamic timeline. */
export interface TimelineEntry {
  entry_id: string;
  event_id: string | null;
  event_type: string;
  sequence_number: number | null;
  timestamp: string | null;
  timestamp_basis: string;
  time_quality: string;
  monotonic_elapsed_seconds: number | null;
  origin: string;
  classification: string;
  package_name: string | null;
  source_artifact_id: string | null;
  source_artifact_sha256: string | null;
  limitations: string[];
}

/** The timeline of a case. */
export interface TimelineResponse {
  entries: TimelineEntry[];
  ordering_rule: string;
  limitations: string[];
  coverage: Record<string, unknown>;
  schema_version: string;
}

/** One category of a comparison. */
export interface ComparisonCategory {
  name: string;
  coverage: string;
  missing_sources: string[];
  items: {
    item: string;
    state: string;
    left?: unknown;
    right?: unknown;
    meaning?: string;
  }[];
}

/** A comparison of two artifacts. */
export interface Comparison {
  id: string;
  case_id: string;
  left_artifact_id: string;
  right_artifact_id: string;
  left_artifact_sha256: string;
  right_artifact_sha256: string;
  left_analysis_run_id: string | null;
  right_analysis_run_id: string | null;
  comparison_schema_version: string;
  configuration_digest: string;
  outcome: string;
  missing_sources: string[];
  comparison_result: {
    categories: Record<string, ComparisonCategory>;
    [key: string]: unknown;
  };
  created_at: string;
}

/** One module of the coverage matrix. */
export interface CoverageModule {
  module: string;
  state: string;
  outcome: string;
  explanation: string;
  findings_count: number;
  errors: string[];
  skipped_reasons: string[];
  config_digest: string | null;
  coverage: Record<string, unknown>;
  duration_ms: number | null;
  engine_run_id: string | null;
  engine_version: string | null;
  ruleset_version: string | null;
}

/** The coverage matrix of an analysis. */
export interface Coverage {
  id: string;
  case_id: string;
  analysis_run_id: string;
  artifact_id: string;
  coverage_schema_version: string;
  input_digest: string;
  modules: CoverageModule[];
  intended_module_count: number;
  succeeded_count: number;
  partial_count: number;
  failed_count: number;
  skipped_count: number;
  not_applicable_count: number;
  not_started_count: number;
  completed_module_percent: number;
  covered_regions: Record<string, number>;
  gaps: Record<string, unknown>[];
  not_integrated_engines: string[];
  state: string;
  interpretation: string;
  limitations: string;
  warnings: string[];
  created_at: string;
  created_by: string;
}

/** The analysis opacity. */
export interface Opacity {
  id: string;
  case_id: string;
  analysis_run_id: string;
  artifact_id: string;
  opacity_schema_version: string;
  input_digest: string;
  score: number;
  concealment_score: number;
  limit_score: number;
  dimension_scores: Record<string, number>;
  state: string;
  signals: Record<string, unknown>[];
  contributing_finding_ids: string[];
  contributing_engine_run_ids: string[];
  interpretation: string;
  limitations: string;
  warnings: string[];
  created_at: string;
  created_by: string;
}

/** The triage priority. */
export interface TriageScore {
  id: string;
  case_id: string;
  analysis_run_id: string;
  artifact_id: string;
  policy_name: string;
  policy_version: string;
  policy_digest: string;
  policy_schema_version: string;
  service_version: string;
  evidence_schema_version: string;
  normalizer_version: string;
  input_digest: string;
  score: number;
  band: string;
  band_meaning: string;
  interpretation: string;
  limitations: string;
  contribution_count: number;
  included_count: number;
  capped_count: number;
  suppressed_count: number;
  not_scored_count: number;
  truncated_group_count: number;
  applied_fallbacks: string[];
  warnings: string[];
  created_at: string;
  created_by: string;
}

/** One grouped finding's contribution to the priority. */
export interface ScoreContribution {
  contribution_id: string;
  group_id: string | null;
  issue_key: string;
  rule_id: string;
  category: string;
  engines: string[];
  supporting_finding_ids: string[];
  contribution_count: number;
  severity: string;
  severity_source: string;
  evidence_strength: string;
  evidence_strength_source: string;
  classification: string;
  classification_source: string;
  confidence: number | null;
  confidence_source: string;
  confidence_was_fallback: boolean;
  severity_weight: number;
  strength_factor: number;
  confidence_factor: number;
  classification_factor: number;
  corroboration_factor: number;
  corroboration_source: string;
  suppression_factor: number;
  suppression_source: string;
  raw_amount: number;
  applied_cap: number | null;
  amount: number;
  state: string;
  exclusion_reason: string | null;
  explanation: string;
  evidence_references: string[];
  native_scores: Record<string, unknown>[];
}

/** A page of contributions. */
export interface ScoreContributionPage {
  total: number;
  limit: number;
  offset: number;
  truncated: boolean;
  items: ScoreContribution[];
}

/**
 * The three outputs of the analysis surface.
 *
 * They are separate values that answer separate questions. They are
 * never summed, and a client that renders them as one number has
 * misread the contract.
 */
export interface AnalysisSurface {
  case_id: string;
  triage_score: TriageScore | null;
  opacity: Opacity | null;
  coverage: Coverage | null;
  payload_version: string;
}

/** A dynamic trace artifact. */
export interface DynamicTrace {
  id: string;
  case_id: string;
  object_id: string;
  sha256: string;
  size_bytes: number;
  mime_type: string | null;
  original_filename: string;
  status: string;
  acquired_at: string;
  storage_backend: string;
  validation_warnings: string[];
  evidence_source: string | null;
}

/** The status of the dynamic trace of an artifact. */
export interface DynamicTraceStatus {
  artifact: DynamicTrace;
  replay_status: string;
  replay_outcome: string | null;
  replay_error_category: string | null;
  report_object_id: string | null;
  report_sha256: string | null;
}

/** The body of a job creation request. */
export interface JobCreateRequest {
  case_id: string;
  artifact_id: string;
  engines: {
    engine: string;
    engine_version: string;
    ruleset_version?: string | null;
    config_digest?: string;
    priority?: number;
    timeout_seconds?: number;
    resource_limits?: Record<string, number>;
  }[];
}

/** The case identity recorded in a saved report. */
export interface ReportCase {
  case_id: string;
  name: string;
  created_at: string;
  created_by: string;
  retention_policy: string | null;
  legal_hold: boolean;
}

/** The artifact identity recorded in a saved report. */
export interface ReportArtifact {
  artifact_id: string;
  object_id: string | null;
  original_filename: string;
  sha256: string;
  size_bytes: number;
  mime_type: string | null;
  source: string;
  status: string;
  acquired_at: string;
  acquired_by: string;
  parent_object_id: string | null;
  transform: string | null;
}

/** A finding as frozen into a saved report. */
export interface ReportFinding {
  finding_id: string;
  title: string;
  description: string | null;
  category: string;
  severity: string;
  confidence: number | null;
  engine: string;
  engine_version: string;
  rule_id: string;
  rule_title: string | null;
  rule_version: string | null;
  evidence: {
    type: string;
    identifier: string;
    location: string | null;
    description: string | null;
    raw_output_object_id: string | null;
    raw_output_sha256: string | null;
    data: Record<string, unknown>;
  }[];
  evidence_classification: string;
  evidence_strength: string;
  source_artifact_sha256: string;
  source_location: Record<string, unknown> | null;
  observed_at: string;
  provenance: Record<string, unknown>;
  raw_output_object_id: string | null;
  raw_output_sha256: string | null;
  remediation: string | null;
  mitre_attack: string[];
  tags: string[];
  triage_status: string;
}

/** An engine run as frozen into a saved report. */
export interface ReportEngineRun {
  engine: string;
  engine_version: string;
  ruleset_version: string | null;
  config_digest: string;
  adapter_version: string | null;
  normalizer_version: string | null;
  tool_version: string | null;
  tool_digest: string | null;
  status: string;
  outcome: string;
  reason: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  errors: string[];
  skipped_reasons: string[];
  raw_output_object_id: string | null;
  raw_output_sha256: string | null;
  raw_output_format: string | null;
  raw_output_size_bytes: number | null;
  findings_count: number;
  coverage: Record<string, unknown>;
}

/** A triage score as frozen into a saved report. */
export interface ReportTriageScore {
  schema_version: string;
  policy_name: string;
  policy_version: string;
  policy_digest: string;
  service_version: string;
  evidence_schema_version: string;
  normalizer_version: string;
  input_digest: string;
  score: number;
  band: string;
  band_meaning: string;
  interpretation: string;
  limitations: string;
  contribution_count: number;
  included_count: number;
  capped_count: number;
  suppressed_count: number;
  not_scored_count: number;
  truncated_group_count: number;
  applied_fallbacks: string[];
  warnings: string[];
  contributions: Record<string, unknown>[];
}

/** The opacity of the analysed surface, as frozen into a report. */
export interface ReportOpacity {
  schema_version: string;
  state: string;
  score: number;
  concealment_score: number;
  limit_score: number;
  interpretation: string;
  limitations: string;
  dimension_scores: Record<string, unknown>;
  contributing_engine_run_ids: string[];
  contributing_finding_ids: string[];
  signals: Record<string, unknown>[];
  warnings: string[];
}

/** Coverage as frozen into a saved report. */
export interface ReportCoverage {
  schema_version: string;
  intended_module_count: number;
  succeeded_count: number;
  partial_count: number;
  failed_count: number;
  skipped_count: number;
  not_applicable_count: number;
  not_started_count: number;
  completed_module_percent: number;
  state: string;
  interpretation: string;
  limitations: string;
  modules: Record<string, unknown>[];
  gaps: Record<string, unknown>[];
  covered_regions: Record<string, unknown>;
  not_integrated_engines: string[];
  warnings: string[];
}

/** One saved report, rehydrated from its stored payload. */
export interface Report {
  schema_version: string;
  report_id: string;
  case: ReportCase;
  analysis_run_id: string;
  artifact: ReportArtifact;
  configuration_digest: string;
  engine_versions: Record<string, unknown>;
  ruleset_versions: Record<string, unknown>;
  config_digests: Record<string, unknown>;
  engine_runs: ReportEngineRun[];
  findings: ReportFinding[];
  triage_score: ReportTriageScore | null;
  opacity: ReportOpacity | null;
  coverage: ReportCoverage | null;
  graph: Record<string, unknown> | null;
  comparison: Record<string, unknown> | null;
  timeline: Record<string, unknown> | null;
  created_at: string;
  created_by: string;
  digest: string;
  digest_semantics: string;
  export_id: string | null;
  export_at: string | null;
}

/** One saved report without its full payload. */
export interface ReportSummary {
  report_id: string;
  digest: string;
  schema_version: string;
  analysis_run_id: string;
  created_at: string;
  created_by: string;
  export_id: string | null;
  export_at: string | null;
  has_pdf: boolean;
  has_package: boolean;
  pdf_digest: string | null;
  package_digest: string | null;
}

/** A page of saved reports. */
export interface ReportListResponse {
  total: number;
  limit: number;
  offset: number;
  items: ReportSummary[];
}

/** The identity of a built evidence package. */
export interface EvidencePackage {
  package_id: string;
  package_digest: string;
  manifest_digest: string;
  export_id: string;
  export_at: string;
  size_bytes: number;
  artifact_count: number;
  file_count: number;
  download_url: string;
}

/** The result of verifying a stored evidence package. */
export interface PackageVerification {
  verified: boolean;
  signed: boolean;
  signature_verified: boolean;
  integrity_scope: string;
  package_digest: string;
  manifest_digest: string | null;
  report_digest: string | null;
  export_id: string | null;
  artifact_count: number;
  file_count: number;
  failures: string[];
}

/** One model claim and the finding ids it cites. */
export interface BriefClaim {
  claim_id: string;
  text: string;
  claim_type: string;
  evidence_refs: string[];
  confidence: number | null;
  support_state: string;
}

/** A claim or section removed by the citation check. */
export interface BriefRejectedItem {
  kind: string;
  text: string | null;
  claimed_type: string;
  reason: string;
  evidence_refs: string[];
}

/** A narrative section with the evidence it cites. */
export interface BriefSection {
  section_id: string;
  title: string;
  content: string;
  evidence_refs: string[];
}

/** One saved, evidence-grounded AI brief. */
export interface Brief {
  schema_version: string;
  brief_id: string;
  report_id: string;
  report_digest: string;
  case_id: string;
  analysis_run_id: string;
  status: string;
  provider: string;
  model: string;
  prompt_template_version: string;
  prompt_sha256: string;
  response_sha256: string | null;
  input_digest: string;
  external_transfer: boolean;
  consent_recorded: boolean;
  consent_reference: string | null;
  claims: BriefClaim[];
  rejected_claims: BriefRejectedItem[];
  sections: BriefSection[];
  limitations: string[];
  created_at: string;
  created_by: string;
}

/** A page of saved AI briefs. */
export interface BriefListResponse {
  total: number;
  limit: number;
  offset: number;
  items: Brief[];
}

/** Whether this deployment can generate a brief, and under what limits. */
export interface AIStatus {
  enabled: boolean;
  reason: string | null;
  provider: string;
  model: string;
  local_only: boolean;
  external_provider_enabled: boolean;
  prompt_template_version: string;
  brief_schema_version: string;
  limitations: string[];
}

/* ------------------------------------------------------------------ *
 * AI analyst: capability, one probe, one assessment (Phase 15)
 * ------------------------------------------------------------------ */

/**
 * What this deployment can do with AI, stated without pretending.
 *
 * `connectivity` is always `not_checked` here: reading this never contacts
 * a provider. Reaching out is a separate, explicit, consent-gated call.
 */
export interface AIAnalystStatus {
  enabled: boolean;
  reason: string | null;
  provider: string;
  model: string;
  local_only: boolean;
  external_provider_enabled: boolean;
  mode: string;
  base_url_host: string | null;
  connectivity: string;
  configuration_error: string | null;
  prompt_template_version: string;
  brief_schema_version: string;
  assessment_schema_version: string;
  assessment_prompt_template_version: string;
  providers: string[];
  limits: Record<string, number>;
  limitations: string[];
}

/**
 * The result of one explicit provider probe.
 *
 * Connectivity, model availability and generation are three separate
 * states: a reachable endpoint that produced nothing is not "healthy".
 */
export interface AIHealth {
  provider: string;
  model: string;
  host: string;
  local_only: boolean;
  profile: string;
  status: string;
  connectivity_ok: boolean;
  generation_ok: boolean;
  model_available: boolean;
  models_listing_supported: boolean;
  models: string[];
  latency_ms: number | null;
  error_code: string | null;
  message: string | null;
  checked_at: string | null;
  cached: boolean;
}

/**
 * How a statement relates to the evidence behind it.
 *
 * Not a confidence and not a verdict: `observed` restates a cited finding,
 * `inferred`/`hypothesis` reason beyond it, and `unknown`/`limitation`
 * record what the evidence does not say.
 */
export type AssessmentProvenance =
  | "observed"
  | "inferred"
  | "hypothesis"
  | "unknown"
  | "limitation";

/** One statement, the provenance it claims, and the findings behind it. */
export interface AssessmentStatement {
  statement_id: string;
  text: string;
  provenance: AssessmentProvenance;
  evidence_refs: string[];
  confidence: number | null;
  support_state: string;
}

/**
 * A statement the citation check refused, kept as metadata only.
 *
 * It is not analysis output: no sentence of it is rendered as a finding or
 * a conclusion, and `text` is populated only on an explicit disclosure
 * request.
 */
export interface WithheldStatement {
  kind: string;
  statement_id: string;
  reason: string;
  claimed_provenance: string;
  evidence_refs: string[];
  text: string | null;
}

/** One saved, evidence-grounded assessment. */
export interface Assessment {
  schema_version: string;
  assessment_id: string;
  case_id: string;
  report_id: string;
  report_digest: string;
  analysis_run_id: string;
  status: string;
  provider: string;
  model: string;
  prompt_template_version: string;
  prompt_sha256: string;
  response_sha256: string | null;
  input_digest: string;
  external_transfer: boolean;
  consent_recorded: boolean;
  consent_reference: string | null;
  statements: AssessmentStatement[];
  withheld: WithheldStatement[];
  limitations: string[];
  created_at: string;
  created_by: string;
}

/** A page of saved assessments. */
export interface AssessmentListResponse {
  total: number;
  limit: number;
  offset: number;
  items: Assessment[];
}

/* ------------------------------------------------------------------ *
 * Threat intelligence and data lifecycle (Phase 14)
 * ------------------------------------------------------------------ */

/** An imported offline STIX indicator snapshot. */
export interface IntelSnapshot {
  snapshot_id: string;
  name: string;
  source: string;
  source_version: string;
  license: string;
  redistribution_notes: string;
  schema_version: string;
  bundle_sha256: string;
  signature_status: string;
  object_count: number;
  indicator_count: number;
  skipped_count: number;
  warnings: string[];
  active: boolean;
  valid_from: string | null;
  valid_until: string | null;
  imported_at: string;
  imported_by: string;
  activated_at: string | null;
}

/** A page of intelligence snapshots. */
export interface IntelSnapshotList {
  total: number;
  limit: number;
  offset: number;
  items: IntelSnapshot[];
}

/** The result of importing a snapshot. */
export interface IntelSnapshotImport {
  snapshot: IntelSnapshot;
  created: boolean;
}

/** One indicator in an offline snapshot. */
export interface IntelIndicator {
  stix_id: string;
  indicator_type: string;
  indicator_subtype: string | null;
  value: string;
  value_digest: string;
  pattern: string;
  name: string | null;
  description: string | null;
  confidence: number | null;
  labels: string[];
  valid_from: string | null;
  valid_until: string | null;
  revoked: boolean;
  external_references: Record<string, unknown>[];
}

/** A page of indicators in one snapshot. */
export interface IntelIndicatorList {
  total: number;
  limit: number;
  offset: number;
  items: IntelIndicator[];
}

/** A configured external intelligence provider. */
export interface IntelProvider {
  provider: string;
  enabled: boolean;
  available: boolean;
  credential_configured: boolean;
  terms_url: string;
  terms_version: string;
  license: string;
  supported_query_types: string[];
  config_digest: string;
  updated_at: string;
  updated_by: string;
}

/** The providers this deployment knows. */
export interface IntelProviderList {
  items: IntelProvider[];
}

/** The answer to one consented provider lookup. */
export interface IntelLookup {
  provider: string;
  query_type: string;
  status: string;
  summary: Record<string, unknown>;
  cache_hit: boolean;
  stale: boolean;
  expires_at: string | null;
  detail: string | null;
  provider_version: string;
}

/** One row of a case's provider lookup history. */
export interface IntelQuery {
  provider: string;
  query_type: string;
  query_value_digest: string;
  status: string;
  http_status: number | null;
  duration_ms: number | null;
  response_sha256: string | null;
  cache_hit: boolean;
  stale: boolean;
  consent_recorded: boolean;
  error_detail: string | null;
  provider_version: string;
  searched_at: string;
  expires_at: string | null;
}

/** A page of provider lookup history. */
export interface IntelQueryList {
  total: number;
  limit: number;
  offset: number;
  items: IntelQuery[];
}

/** One offline match between a case indicator and an active snapshot. */
export interface IntelMatch {
  node_id: string;
  artifact_id: string | null;
  finding_id: string | null;
  observed_label: string;
  indicator_type: string;
  indicator_subtype: string | null;
  indicator_value: string;
  indicator_name: string | null;
  confidence: number | null;
  labels: string[];
  valid_until: string | null;
  stix_id: string;
  snapshot_id: string;
}

/** The snapshot identity carried by a case match response. */
export interface IntelMatchSnapshot {
  snapshot_id: string;
  name: string;
  source: string;
  source_version: string;
  license: string;
  redistribution_notes: string;
  schema_version: string;
  bundle_sha256: string;
  signature_status: string;
  indicator_count: number;
  skipped_count: number;
  valid_from: string | null;
  valid_until: string | null;
  activated_at: string | null;
}

/** The result of matching a case against the active snapshot. */
export interface IntelMatches {
  snapshot: IntelMatchSnapshot | null;
  matches: IntelMatch[];
  status: string;
  detail: string | null;
}

/** A versioned YARA rule pack. */
export interface YaraPack {
  pack_id: string;
  name: string;
  version: string;
  source: string;
  license: string;
  rules_sha256: string;
  status: string;
  created_at: string;
  created_by: string;
  activated_at: string | null;
}

/** A page of YARA packs. */
export interface YaraPackList {
  total: number;
  limit: number;
  offset: number;
  items: YaraPack[];
}

/** The result of creating a YARA pack. */
export interface YaraPackCreate {
  pack: YaraPack;
  created: boolean;
}

/** A pack with the exact rule text an analyst supplied. */
export interface YaraPackDetail extends YaraPack {
  rules_text: string;
}

/** One case eligible for retention deletion. */
export interface RetentionCandidate {
  case_id: string;
  name: string;
  retention_policy: string;
  deleted_at: string;
  expires_at: string;
  artifact_count: number;
  total_size_bytes: number;
}

/** The dry-run of the retention workflow. */
export interface RetentionPreview {
  evaluated_cases: number;
  skipped_legal_hold: number;
  skipped_missing_window: number;
  total_bytes: number;
  candidates: RetentionCandidate[];
}

/** The result of actually running retention. */
export interface RetentionRun {
  evaluated_cases: number;
  skipped_legal_hold: number;
  skipped_missing_window: number;
  total_bytes: number;
  candidates: RetentionCandidate[];
  deleted_case_ids: string[];
  failures: Record<string, string>[];
}

/** The result of purging one case's cached provider answers. */
export interface IntelCachePurge {
  purged: number;
}
