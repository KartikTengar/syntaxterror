"use client"
import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"
export function StatusBadge({ status }: { status: string }) { const tone = status === "verified" || status === "completed" ? "bg-success/10 text-success border-success/25" : status === "warning" || status === "in-progress" ? "bg-warning/10 text-warning border-warning/25" : "bg-primary/10 text-primary border-primary/25"; return <Badge variant="outline" className={cn("capitalize", tone)}>{status.replace("-", " ")}</Badge> }
