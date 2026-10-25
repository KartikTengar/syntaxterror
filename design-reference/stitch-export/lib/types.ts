import React from "react"

export type Section = "overview" | "cases" | "artifacts" | "analyses" | "findings" | "evidence" | "reports" | "verification" | "settings"
export type Status = "open" | "in-progress" | "completed" | "queued" | "failed" | "warning" | "verified" | "incomplete"

export interface CaseRecord { id: string; name: string; status: Status; artifacts: number; analyses: number; updatedAt: string; owner: string }
export interface ArtifactRecord { id: string; filename: string; packageName: string; size: string; sha256: string; caseId: string; uploadedAt: string; analysisStatus: Status }
export interface AnalysisRecord { id: string; artifact: string; caseId: string; engines: string[]; status: Status; progress: number; startedAt: string; completedAt?: string; findings: number }
export interface FindingRecord { id: string; title: string; severity: "critical" | "high" | "medium" | "low"; description: string; artifact: string; engine: string; rule: string; evidence: string; review: "unreviewed" | "reviewed" }
export interface ReportRecord { id: string; title: string; caseId: string; version: string; status: Status; createdAt: string; format: string }
export interface VerificationRecord { id: string; packageName: string; manifest: string; status: Status; digest: string; checkedAt: string; entries: number; invalid: number }
export interface NavigationItem { id: Section; label: string; icon: React.ComponentType<{ className?: string }>; badge?: number }
