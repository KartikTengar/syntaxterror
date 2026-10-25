"use client"

import type { Section } from "@/lib/types"
import { OverviewContent, CasesContent, ArtifactsContent, AnalysesContent, FindingsContent, EvidenceGraphContent, ReportsContent, VerificationContent } from "./content/investigation-pages"
import { SettingsContent } from "./content/settings-content"
import { Button } from "@/components/ui/button"
import { Plus, Upload, RefreshCw, Filter } from "lucide-react"

interface MainContentProps { activeSection: Section }
const sectionConfig: Record<Section, { title: string; subtitle: string }> = {
  overview: { title: "Investigation overview", subtitle: "A focused view of active DroidTrace work" },
  cases: { title: "Cases", subtitle: "Forensic case management" },
  artifacts: { title: "Artifacts / APKs", subtitle: "Android packages and artifact provenance" },
  analyses: { title: "Analyses", subtitle: "Analysis runs, engines, and results" },
  findings: { title: "Findings", subtitle: "Security findings and supporting evidence" },
  evidence: { title: "Evidence graph", subtitle: "Relationships across verified investigation records" },
  reports: { title: "Reports", subtitle: "Forensic reports and exports" },
  verification: { title: "Verification", subtitle: "Evidence package integrity checks" },
  settings: { title: "Settings", subtitle: "DroidTrace workspace configuration" },
}
function Content({ section }: { section: Section }) { switch (section) { case "overview": return <OverviewContent />; case "cases": return <CasesContent />; case "artifacts": return <ArtifactsContent />; case "analyses": return <AnalysesContent />; case "findings": return <FindingsContent />; case "evidence": return <EvidenceGraphContent />; case "reports": return <ReportsContent />; case "verification": return <VerificationContent />; case "settings": return <SettingsContent /> } }
export function MainContent({ activeSection }: MainContentProps) {
  const config = sectionConfig[activeSection]
  return <div className="flex min-w-0 flex-1 flex-col overflow-hidden rounded-2xl border border-border bg-background shadow-lg shadow-black/20"><header className="flex min-h-16 shrink-0 items-center justify-between gap-4 border-b border-border bg-card px-6"><div><h1 className="text-lg font-semibold tracking-tight">{config.title}</h1><p className="text-sm text-muted-foreground">{config.subtitle}</p></div><div className="flex items-center gap-2">{activeSection === "cases" && <Button size="sm" className="gap-2"><Plus data-icon="inline-start" />Create case</Button>}{activeSection === "artifacts" && <Button size="sm" className="gap-2"><Upload data-icon="inline-start" />Upload APK</Button>}{["analyses", "findings"].includes(activeSection) && <Button size="sm" variant="outline" className="gap-2"><Filter data-icon="inline-start" />Filter</Button>}{activeSection !== "settings" && <Button size="sm" variant="outline" className="gap-2"><RefreshCw data-icon="inline-start" />Refresh</Button>}</div></header><main className="flex-1 overflow-y-auto p-6"><Content section={activeSection} /></main></div>
}
