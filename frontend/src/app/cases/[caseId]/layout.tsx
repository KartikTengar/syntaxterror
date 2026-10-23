import { CaseWorkspaceShell } from "@/components/shell/case-workspace";

export default async function CaseLayout({
  children,
  params,
}: {
  children: React.ReactNode;
  params: Promise<{ caseId: string }>;
}) {
  const { caseId } = await params;

  return <CaseWorkspaceShell caseId={caseId}>{children}</CaseWorkspaceShell>;
}
