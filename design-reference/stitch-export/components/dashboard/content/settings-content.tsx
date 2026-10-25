"use client"

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Button } from "@/components/ui/button"

export function SettingsContent() {
  return <div className="grid max-w-4xl gap-5 lg:grid-cols-2"><Card><CardHeader><CardTitle>Workspace settings</CardTitle><CardDescription>Configure the investigation workspace.</CardDescription></CardHeader><CardContent className="flex flex-col gap-5"><div className="flex flex-col gap-2"><Label htmlFor="workspace">Workspace name</Label><Input id="workspace" defaultValue="DroidTrace Investigations" aria-label="Workspace name" /></div><div className="flex items-center justify-between rounded-lg border p-3"><div><p className="text-sm font-medium">Compact navigation</p><p className="text-xs text-muted-foreground">Keep investigation tools dense and scannable.</p></div><Switch defaultChecked /></div><Button className="self-start">Save settings</Button></CardContent></Card><Card><CardHeader><CardTitle>Data boundaries</CardTitle><CardDescription>Current frontend integration state.</CardDescription></CardHeader><CardContent className="flex flex-col gap-3 text-sm text-muted-foreground"><p>This exported interface uses clearly labeled development fixtures.</p><p>Connect case, artifact, analysis, finding, report, and verification actions to the DroidTrace API before enabling production mutations.</p></CardContent></Card></div>
}
