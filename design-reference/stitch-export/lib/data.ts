import type { AnalysisRecord, ArtifactRecord, CaseRecord, FindingRecord, ReportRecord, VerificationRecord } from "./types"

export const cases: CaseRecord[] = [
  { id: "CASE-1042", name: "Orion Mobile Banking Review", status: "in-progress", artifacts: 3, analyses: 5, updatedAt: "Today, 09:42", owner: "Investigation Team" },
  { id: "CASE-1038", name: "Northstar Credential Exposure", status: "open", artifacts: 2, analyses: 2, updatedAt: "Yesterday, 16:18", owner: "Threat Research" },
  { id: "CASE-1029", name: "Field Device Integrity Check", status: "completed", artifacts: 6, analyses: 9, updatedAt: "Oct 22, 2026", owner: "Digital Forensics" },
  { id: "CASE-1024", name: "Atlas SDK Supply Chain Review", status: "open", artifacts: 1, analyses: 1, updatedAt: "Oct 20, 2026", owner: "Mobile Security" },
]

export const artifacts: ArtifactRecord[] = [
  { id: "APK-8831", filename: "orion-release-4.8.2.apk", packageName: "com.orion.mobile", size: "48.2 MB", sha256: "a7f3…9c21", caseId: "CASE-1042", uploadedAt: "Today, 09:31", analysisStatus: "in-progress" },
  { id: "APK-8828", filename: "northstar-prod.apk", packageName: "com.northstar.wallet", size: "31.8 MB", sha256: "7d19…bb04", caseId: "CASE-1038", uploadedAt: "Yesterday, 16:02", analysisStatus: "completed" },
  { id: "APK-8814", filename: "field-agent-2.1.0.apk", packageName: "com.atlas.field", size: "72.4 MB", sha256: "2bc4…e882", caseId: "CASE-1029", uploadedAt: "Oct 22, 2026", analysisStatus: "verified" },
]

export const analyses: AnalysisRecord[] = [
  { id: "RUN-5519", artifact: "orion-release-4.8.2.apk", caseId: "CASE-1042", engines: ["APKiD", "Androguard", "Quark"], status: "in-progress", progress: 68, startedAt: "Today, 09:35", findings: 14 },
  { id: "RUN-5517", artifact: "northstar-prod.apk", caseId: "CASE-1038", engines: ["APKiD", "MobSF"], status: "completed", progress: 100, startedAt: "Yesterday, 16:06", completedAt: "Yesterday, 16:22", findings: 8 },
  { id: "RUN-5502", artifact: "field-agent-2.1.0.apk", caseId: "CASE-1029", engines: ["Androguard", "Quark"], status: "completed", progress: 100, startedAt: "Oct 22, 12:14", completedAt: "Oct 22, 12:31", findings: 3 },
]

export const findings: FindingRecord[] = [
  { id: "FND-2081", title: "Exported activity exposes authenticated deep link", severity: "critical", description: "An exported activity accepts an unvalidated intent URI and reaches an authenticated route.", artifact: "orion-release-4.8.2.apk", engine: "Androguard", rule: "ANDROID-COMP-014", evidence: "AndroidManifest.xml:42", review: "unreviewed" },
  { id: "FND-2078", title: "Embedded API credential in native library", severity: "high", description: "A static credential was detected in a bundled native library string table.", artifact: "orion-release-4.8.2.apk", engine: "Quark", rule: "SECRETS-NATIVE-003", evidence: "lib/arm64-v8a/liborion.so", review: "unreviewed" },
  { id: "FND-2064", title: "Debuggable flag enabled in release package", severity: "medium", description: "The application manifest allows debugging on a production-signed artifact.", artifact: "northstar-prod.apk", engine: "APKiD", rule: "ANDROID-MANIFEST-002", evidence: "AndroidManifest.xml:18", review: "reviewed" },
]

export const reports: ReportRecord[] = [
  { id: "RPT-410", title: "Orion Mobile Banking Review", caseId: "CASE-1042", version: "v0.3", status: "in-progress", createdAt: "Today, 10:04", format: "PDF" },
  { id: "RPT-406", title: "Northstar Credential Exposure", caseId: "CASE-1038", version: "v1.0", status: "completed", createdAt: "Yesterday, 17:01", format: "PDF" },
]

export const verifications: VerificationRecord[] = [
  { id: "PKG-022", packageName: "orion-case-evidence.zip", manifest: "manifest.json", status: "verified", digest: "b182…44af", checkedAt: "Today, 10:12", entries: 18, invalid: 0 },
  { id: "PKG-019", packageName: "northstar-export.zip", manifest: "manifest.json", status: "warning", digest: "c93b…1d8a", checkedAt: "Yesterday, 17:10", entries: 11, invalid: 1 },
]
