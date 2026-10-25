import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import {
  ACTIVE_CASE_STORAGE_KEY,
  ActiveCaseProvider,
} from "@/components/shell/active-case";
import { CaseScope } from "@/components/shell/case-scope";
import { mockFetch, renderWithProviders } from "@/test/utils";
import { pathnameMock, resetNavigation } from "@/test/navigation-mock";
import type { Case } from "@/lib/api/types";

/**
 * The case scope tests.
 *
 * The global screens are an adapter over a case-scoped API. These tests
 * pin the three facts the adapter must not blur: which case is being
 * read, what happens when there is no case at all, and that switching
 * the scope is a local preference recorded honestly.
 */

function record(id: string, name: string): Case {
  return {
    id,
    name,
    description: null,
    retention_policy: "default",
    legal_hold: false,
    tags: [],
    created_at: "2026-10-20T09:14:00Z",
    updated_at: "2026-10-24T14:02:00Z",
    deleted_at: null,
    created_by: "analyst",
  };
}

const CASE_A = record(
  "11111111-1111-1111-1111-111111111111",
  "Sideloaded banking trojan",
);
const CASE_B = record(
  "22222222-2222-2222-2222-222222222222",
  "Vendor build certificate mismatch",
);

function casesPage(items: Case[]) {
  return { total: items.length, limit: 50, offset: 0, items };
}

describe("the case scope", () => {
  beforeEach(() => {
    resetNavigation();
    window.localStorage.clear();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("reads the case in the route and says so", async () => {
    pathnameMock.current = `/cases/${CASE_A.id}`;
    mockFetch({
      [`/api/v1/cases/${CASE_A.id}`]: CASE_A,
      "/api/v1/cases": casesPage([CASE_A, CASE_B]),
    });

    renderWithProviders(
      <ActiveCaseProvider>
        <CaseScope>{(caseId) => <p>scoped to {caseId}</p>}</CaseScope>
      </ActiveCaseProvider>,
    );

    expect(
      await screen.findByText(`scoped to ${CASE_A.id}`),
    ).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: /active case/i })).toHaveValue(
      CASE_A.id,
    );
    expect(screen.getByRole("link", { name: /open case/i })).toHaveAttribute(
      "href",
      `/cases/${CASE_A.id}`,
    );
  });

  it("says there is no case instead of rendering an empty investigation", async () => {
    pathnameMock.current = "/artifacts";
    mockFetch({ "/api/v1/cases": casesPage([]) });

    renderWithProviders(
      <ActiveCaseProvider>
        <CaseScope>{() => <p>never rendered</p>}</CaseScope>
      </ActiveCaseProvider>,
    );

    expect(
      await screen.findByText("There is no case to scope this view."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /create a case/i }),
    ).toHaveAttribute("href", "/cases/new");
    expect(screen.queryByText("never rendered")).not.toBeInTheDocument();
  });

  it("persists a switched case as a local preference", async () => {
    pathnameMock.current = "/artifacts";
    window.localStorage.setItem(ACTIVE_CASE_STORAGE_KEY, CASE_A.id);
    mockFetch({
      [`/api/v1/cases/${CASE_A.id}`]: CASE_A,
      [`/api/v1/cases/${CASE_B.id}`]: CASE_B,
      "/api/v1/cases": casesPage([CASE_A, CASE_B]),
    });

    const user = userEvent.setup();
    renderWithProviders(
      <ActiveCaseProvider>
        <CaseScope>{(caseId) => <p>scoped to {caseId}</p>}</CaseScope>
      </ActiveCaseProvider>,
    );

    const select = await screen.findByRole("combobox", {
      name: /active case/i,
    });
    expect(select).toHaveValue(CASE_A.id);
    await screen.findByRole("option", { name: CASE_B.name });

    await user.selectOptions(select, CASE_B.id);

    expect(window.localStorage.getItem(ACTIVE_CASE_STORAGE_KEY)).toBe(
      CASE_B.id,
    );
    expect(screen.getByText(`scoped to ${CASE_B.id}`)).toBeInTheDocument();
  });
});
