"use client"

import { Activity, FileCheck2, ShieldCheck } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { verifications } from "@/lib/data"
import { StatusBadge } from "@/components/dashboard/status-badge"

export function RightPanel() {
  return <aside className="hidden h-full w-[280px] shrink-0 overflow-y-auto rounded-2xl border border-border bg-card p-4 shadow-lg shadow-black/20 xl:block"><div className="flex flex-col gap-4"><Card><CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><Activity className="size-4 text-primary" />Workspace context</CardTitle></CardHeader><CardContent className="flex flex-col gap-3 text-sm"><div className="flex items-center justify-between"><span className="text-muted-foreground">Active case</span><span className="font-mono">CASE-1042</span></div><div className="flex items-center justify-between"><span className="text-muted-foreground">Selected APK</span><span className="max-w-32 truncate">orion-release</span></div><div className="flex items-center justify-between"><span className="text-muted-foreground">Open findings</span><span>14</span></div></CardContent></Card><Card><CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><ShieldCheck className="size-4 text-primary" />Evidence status</CardTitle></CardHeader><CardContent className="flex flex-col gap-3">{verifications.map((item) => <div key={item.id} className="flex items-start gap-2"><FileCheck2 className="mt-0.5 size-4 text-muted-foreground" /><div className="min-w-0 flex-1"><p className="truncate text-sm">{item.packageName}</p><p className="text-xs text-muted-foreground">{item.entries} entries · {item.invalid} invalid</p></div><StatusBadge status={item.status} /></div>)}</CardContent></Card></div></aside>
}
