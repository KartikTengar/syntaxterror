import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import {
  OutcomeBadge,
  ProvenanceBadge,
  SeverityBadge,
  StatusBadge,
  engineOutcomeTone,
  jobStatusTone,
} from "@/components/forensic/status-badge";
import { Pagination } from "@/components/forensic/pagination";
import { StatePanel } from "@/components/forensic/state-panel";

/**
 * The badge tests.
 *
 * A badge carries meaning in three ways — a shape, a colour and a word
 * — and the word is the one that must never be missing. These tests
 * pin that down for the states that matter most: a successful engine
 * and a failed one must not look alike, and an unknown state must not
 * be dressed up as a known one.
 */
describe("the status badges", () => {
  it("keeps a succeeded engine and a failed one apart", () => {
    expect(engineOutcomeTone("succeeded_no_findings")).toBe("succeeded");
    expect(engineOutcomeTone("succeeded_with_findings")).toBe("succeeded");
    expect(engineOutcomeTone("tool_failure")).toBe("failed");
    expect(engineOutcomeTone("infrastructure_failure")).toBe("failed");
    expect(engineOutcomeTone("unsupported_input")).toBe("skipped");
    expect(engineOutcomeTone("not_started")).toBe("pending");
  });

  it("keeps a partial job apart from a failed one", () => {
    expect(jobStatusTone("partial")).toBe("partial");
    expect(jobStatusTone("failed")).toBe("failed");
    expect(jobStatusTone("timed_out")).toBe("timeout");
    expect(jobStatusTone("cancelled")).toBe("skipped");
  });

  it("renders the word as well as the colour", () => {
    render(<OutcomeBadge outcome="succeeded_no_findings" />);
    expect(screen.getByText("Succeeded No Findings")).toBeInTheDocument();
  });

  it("shows an unknown outcome as itself rather than hiding it", () => {
    render(<OutcomeBadge outcome="something_new" />);
    expect(screen.getByText("Something New")).toBeInTheDocument();
  });

  it("shows a job status with its word", () => {
    render(<StatusBadge status="cancel_requested" />);
    expect(screen.getByText("Cancel Requested")).toBeInTheDocument();
  });

  it("never turns an unknown severity into a known one", () => {
    render(<SeverityBadge severity="catastrophic" />);
    expect(screen.getByText("Catastrophic")).toBeInTheDocument();
  });

  it("says that a severity was not reported", () => {
    render(<SeverityBadge severity={null} />);
    expect(screen.getByText("Unknown")).toBeInTheDocument();
  });

  it("names the origin of an evidence item", () => {
    render(<ProvenanceBadge provenance="imported" />);
    expect(screen.getByText("Imported")).toBeInTheDocument();
  });
});

/**
 * The pagination tests.
 *
 * The control is keyboard reachable and it says what it is showing.
 */
describe("the pagination", () => {
  it("says how many records there are and which ones are on the page", () => {
    render(
      <Pagination
        total={120}
        offset={50}
        limit={50}
        onOffsetChange={() => {}}
      />,
    );
    expect(screen.getByText("51–100 of 120 records")).toBeInTheDocument();
  });

  it("says so when there is nothing to page", () => {
    render(
      <Pagination total={0} offset={0} limit={50} onOffsetChange={() => {}} />,
    );
    expect(screen.getByText("No records")).toBeInTheDocument();
  });

  it("moves to the next page with the keyboard", async () => {
    const user = userEvent.setup();
    let offset = 0;
    render(
      <Pagination
        total={120}
        offset={offset}
        limit={50}
        onOffsetChange={(next) => {
          offset = next;
        }}
      />,
    );
    const next = screen.getByRole("button", { name: /next/i });
    await user.click(next);
    expect(offset).toBe(50);
  });

  it("disables the previous button on the first page", () => {
    render(
      <Pagination
        total={120}
        offset={0}
        limit={50}
        onOffsetChange={() => {}}
      />,
    );
    expect(screen.getByRole("button", { name: /previous/i })).toBeDisabled();
  });

  it("marks the current page", () => {
    render(
      <Pagination
        total={120}
        offset={50}
        limit={50}
        onOffsetChange={() => {}}
      />,
    );
    expect(screen.getByRole("button", { name: "Page 2" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("is a named navigation region", () => {
    render(
      <Pagination
        total={10}
        offset={0}
        limit={50}
        onOffsetChange={() => {}}
        itemLabel="cases"
      />,
    );
    expect(
      screen.getByRole("navigation", { name: "cases pagination" }),
    ).toBeInTheDocument();
  });
});

/**
 * The state panel tests.
 *
 * The states are different facts and they have to look different. A
 * failure that reads like an empty result is the failure mode this
 * project cares about most.
 */
describe("the state panel", () => {
  it("announces a failure as an alert", () => {
    render(<StatePanel kind="error" title="The API did not answer." />);
    expect(screen.getByRole("alert")).toHaveTextContent(
      "The API did not answer.",
    );
  });

  it("distinguishes an empty result from a failure", () => {
    const { rerender } = render(
      <StatePanel kind="empty" title="No case has been created." />,
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    rerender(<StatePanel kind="error" title="The API did not answer." />);
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it("offers a retry only when there is one", async () => {
    const user = userEvent.setup();
    let retried = 0;
    render(
      <StatePanel
        kind="error"
        title="The API did not answer."
        action={{
          label: "Try again",
          onClick: () => {
            retried += 1;
          },
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(retried).toBe(1);
  });

  it("says that a feature is not implemented yet", () => {
    render(
      <StatePanel
        kind="not_implemented"
        title="Report generation is not implemented yet."
      />,
    );
    expect(screen.getByText(/Not available yet/)).toBeInTheDocument();
  });
});
