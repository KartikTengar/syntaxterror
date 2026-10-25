"use client";

import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ApiError } from "@/lib/api/errors";
import { ThemeProvider } from "@/components/theme-provider";

/**
 * The query client.
 *
 * The defaults are chosen for a forensic workstation, not for a
 * dashboard:
 *
 * * `retry` is off for anything that is not worth retrying. A refused
 *   credential will be refused again; a case that is not the caller's
 *   will still not be the caller's. Retrying those only delays the
 *   honest answer.
 * * `refetchOnWindowFocus` is off. A background refresh in the middle
 *   of reading a finding would move the content under the analyst's
 *   cursor.
 * * `staleTime` is short but not zero: a re-read of the same page
 *   should not turn into a request storm.
 */
export function makeQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: (failureCount, error) => {
          if (error instanceof ApiError) {
            if (error.isWorthRetrying) return failureCount < 2;
            return false;
          }
          return failureCount < 1;
        },
        refetchOnWindowFocus: false,
        staleTime: 5_000,
        gcTime: 5 * 60_000,
      },
      mutations: {
        // A mutation is never retried automatically. Repeating a write
        // because the network hiccuped would change what was written.
        retry: false,
      },
    },
  });
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = React.useState(makeQueryClient);
  return (
    <QueryClientProvider client={client}>
      <ThemeProvider>{children}</ThemeProvider>
    </QueryClientProvider>
  );
}
