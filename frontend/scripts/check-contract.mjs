#!/usr/bin/env node
/**
 * The frontend contract check.
 *
 * The TypeScript models in `src/lib/api/types.ts` are a hand-written
 * mirror of the published OpenAPI document. A mirror can drift, and a
 * drifted mirror reads `undefined` at runtime and renders it as if it
 * were a value — which is precisely the failure this project refuses.
 *
 * This script reads the interfaces with the TypeScript compiler and
 * compares them, field by field, with the contract. It runs in CI and
 * it fails loudly when the two disagree.
 *
 * Usage:
 *   npm run contract:check
 *
 * The script is plain JavaScript on purpose: it runs on every Node the
 * CI uses, without a loader flag and without a build step.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ts = require("typescript");

const FRONTEND_ROOT = process.cwd();
const REPOSITORY_ROOT = join(FRONTEND_ROOT, "..");
const TYPES_FILE = join(FRONTEND_ROOT, "src", "lib", "api", "types.ts");
const CONTRACT_FILE = join(
  REPOSITORY_ROOT,
  "shared",
  "api-contracts",
  "openapi-v1.json",
);

/** The client model and the contract schema it mirrors. */
const MODEL_TO_SCHEMA = {
  Session: "SessionResponse",
  Case: "CaseResponse",
  CaseActivity: "CaseActivityResponse",
  Artifact: "ArtifactResponse",
  Job: "JobResponse",
  EngineRun: "TaskResponse",
  Finding: "FindingResponse",
  FindingPage: "FindingListResponse",
  FindingGroup: "FindingGroupResponse",
  FindingGroupMember: "FindingGroupMemberResponse",
  Disposition: "DispositionResponse",
  WorkerStatus: "WorkerStatus",
  GraphNode: "GraphNodeResponse",
  GraphEdge: "GraphEdgeResponse",
  EdgeEvidence: "EdgeEvidenceResponse",
  GraphSnapshot: "GraphSnapshotResponse",
  TimelineEntry: "TimelineEntryResponse",
  TimelineResponse: "TimelineResponse",
  Comparison: "ComparisonResponse",
  Coverage: "CoverageResponse",
  CoverageModule: "CoverageModuleResponse",
  Opacity: "OpacityResponse",
  TriageScore: "TriageScoreResponse",
  ScoreContribution: "ScoreContributionResponse",
  AnalysisSurface: "AnalysisSurfaceResponse",
  QueueStatus: "QueueStatusResponse",
  Report: "Report",
  ReportSummary: "ReportSummary",
  ReportListResponse: "ReportListResponse",
  ReportCase: "ReportCase",
  ReportArtifact: "ReportArtifact",
  ReportFinding: "ReportFinding",
  ReportEngineRun: "ReportEngineRun",
  ReportTriageScore: "ReportTriageScore",
  ReportOpacity: "ReportOpacity",
  ReportCoverage: "ReportCoverage",
  EvidencePackage: "PackageResponse",
  PackageVerification: "PackageVerificationResponse",
  Brief: "Brief",
  BriefListResponse: "BriefListResponse",
  BriefClaim: "BriefClaim",
  BriefRejectedItem: "BriefRejectedItem",
  BriefSection: "BriefSection",
  AIStatus: "AIStatusResponse",
  AIAnalystStatus: "AIAnalystStatusResponse",
  AIHealth: "AIHealthResponse",
  Assessment: "Assessment",
  AssessmentListResponse: "AssessmentListResponse",
  AssessmentStatement: "AssessmentStatement",
  WithheldStatement: "WithheldStatement",
  IntelSnapshot: "SnapshotResponse",
  IntelSnapshotList: "SnapshotListResponse",
  IntelSnapshotImport: "SnapshotImportResponse",
  IntelIndicator: "IndicatorResponse",
  IntelIndicatorList: "IndicatorListResponse",
  IntelProvider: "ProviderResponse",
  IntelProviderList: "ProviderListResponse",
  IntelLookup: "LookupResponse",
  IntelQuery: "QueryHistoryResponse",
  IntelQueryList: "QueryHistoryListResponse",
  IntelCachePurge: "CachePurgeResponse",
  YaraPack: "YaraPackResponse",
  YaraPackList: "YaraPackListResponse",
  YaraPackCreate: "YaraPackCreateResponse",
  RetentionCandidate: "RetentionCandidateResponse",
  RetentionPreview: "RetentionPreviewResponse",
  RetentionRun: "RetentionRunResponse",
};

/**
 * The models that are not compared field by field, and why.
 *
 * `Health` is the honest answer: the health route answers with an
 * untyped dictionary, so the contract publishes no properties for it
 * and there is nothing to compare. The interface reads the fields it
 * knows the route returns, and the runtime test below pins them.
 */
const UNCOMPARED = {
  Health:
    "the health route returns an untyped dictionary; the contract publishes no properties for it",
  Page: "the page envelope is composed by the API from total/limit/offset/items rather than being one schema",
  IntelMatches:
    "the case-match route returns a dict of snapshot, matches, status and detail, so the contract publishes no named schema for it",
  YaraPackDetail:
    "the pack-detail route composes the pack and its rules text from two declarations and the contract publishes no detail schema",
};

function modelFields() {
  const source = readFileSync(TYPES_FILE, "utf-8");
  const file = ts.createSourceFile(
    TYPES_FILE,
    source,
    ts.ScriptTarget.Latest,
    true,
  );
  const fields = new Map();
  for (const statement of file.statements) {
    if (!ts.isInterfaceDeclaration(statement)) continue;
    const members = statement.members
      .filter(ts.isPropertySignature)
      .map((member) => {
        const name = member.name;
        return ts.isIdentifier(name) ? name.text : name.getText(file);
      });
    fields.set(statement.name.text, members);
  }
  return fields;
}

function main() {
  const contract = JSON.parse(readFileSync(CONTRACT_FILE, "utf-8"));
  const schemas = contract.components?.schemas ?? {};
  const models = modelFields();
  const problems = [];

  for (const [model, schemaName] of Object.entries(MODEL_TO_SCHEMA)) {
    const schema = schemas[schemaName];
    if (!schema) {
      problems.push(`${model}: the contract has no schema named ${schemaName}`);
      continue;
    }
    const contractFields = Object.keys(schema.properties ?? {}).sort();
    const clientFields = (models.get(model) ?? []).slice().sort();
    if (clientFields.length === 0) {
      problems.push(`${model}: the client has no interface of that name`);
      continue;
    }
    const extra = clientFields.filter(
      (field) => !contractFields.includes(field),
    );
    const missing = contractFields.filter(
      (field) => !clientFields.includes(field),
    );
    for (const field of extra) {
      problems.push(
        `${model}.${field} is in the client but not in the contract schema ${schemaName}`,
      );
    }
    for (const field of missing) {
      problems.push(
        `${model}.${field} is in the contract schema ${schemaName} but not in the client`,
      );
    }
  }

  for (const [model, reason] of Object.entries(UNCOMPARED)) {
    if (!models.has(model)) {
      problems.push(
        `${model}: the client has no interface of that name (${reason})`,
      );
    }
  }

  if (problems.length > 0) {
    console.error("The frontend models and the published contract disagree:");
    for (const problem of problems) console.error(`  - ${problem}`);
    return 1;
  }

  console.log(
    `The frontend models match the published contract (${Object.keys(MODEL_TO_SCHEMA).length} models compared).`,
  );
  return 0;
}

process.exit(main());
