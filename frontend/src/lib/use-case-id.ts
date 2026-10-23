"use client";

import { useParams } from "next/navigation";

export function useCaseId(fallback?: { caseId: string }): string {
  const params = useParams<{ caseId: string }>();
  return fallback?.caseId ?? params?.caseId ?? "";
}
