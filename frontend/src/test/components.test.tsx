import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { AuditStatusBadge, SeverityBadge, StatusBadge } from "../components/badges";
import { ScoreSummaryCard, SeverityBars } from "../components/charts";
import { EvidenceList, ResultDetail } from "../components/evidence";
import { ProgressBar } from "../components/ui";

describe("badges", () => {
  it("renders human labels for result statuses", () => {
    render(<StatusBadge status="NOT_APPLICABLE" />);
    expect(screen.getByText("N/A")).toBeInTheDocument();
    render(<StatusBadge status="PASS" />);
    expect(screen.getByText("Pass")).toBeInTheDocument();
    render(<StatusBadge status="FAIL" />);
    expect(screen.getByText("Fail")).toBeInTheDocument();
  });

  it("renders severity and audit status", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("critical")).toBeInTheDocument();
    render(<AuditStatusBadge status="running" />);
    expect(screen.getByText("Running")).toBeInTheDocument();
  });
});

describe("ScoreSummaryCard", () => {
  const summary = {
    counts: { PASS: 9, FAIL: 2, UNKNOWN: 5, ERROR: 0, NOT_APPLICABLE: 4 },
    weighted_total: 40,
    weighted_passed: 34,
    weights: { critical: 10, high: 6, medium: 3, low: 1, info: 0 },
    formula: "score = 100 * sum(weight of PASS rules) / sum(weight of PASS and FAIL rules)",
    note: "Check coverage alongside the score",
  };

  it("shows score, coverage, counts and the limitation warning", () => {
    render(<ScoreSummaryCard score={85} coverage={68.4} summary={summary} scanScope="container" />);
    expect(screen.getByText("85.0")).toBeInTheDocument();
    // coverage is rendered in a legend outside the SVG so it cannot overlap the ring
    expect(screen.getByText("coverage 68.4%")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Score 85.0, coverage 68.4%/ })).toBeInTheDocument();
    expect(screen.getByText("PASS: 9")).toBeInTheDocument();
    expect(screen.getByText("UNKNOWN: 5")).toBeInTheDocument();
    expect(screen.getByText("Worker container")).toBeInTheDocument();
    expect(screen.getByText(/A high score does not mean the server is secure/i)).toBeInTheDocument();
    expect(screen.getByText("How the score is calculated")).toBeInTheDocument();
  });

  it("renders n/a when score and coverage are null", () => {
    render(<ScoreSummaryCard score={null} coverage={null} summary={{ counts: {} }} />);
    expect(screen.getAllByText("n/a").length).toBeGreaterThan(0);
    expect(screen.getByText("coverage n/a")).toBeInTheDocument();
  });
});

describe("SeverityBars", () => {
  it("renders counts per severity and an empty note when all zero", () => {
    render(<SeverityBars counts={{ critical: 1, high: 3 }} />);
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    render(<SeverityBars counts={{}} />);
    expect(screen.getByText(/No open findings in the selected scope/)).toBeInTheDocument();
  });
});

describe("EvidenceList and ResultDetail", () => {
  it("shows the source and excerpt of every evidence item", () => {
    render(<EvidenceList evidence={[{ source: "sshd -T", description: "Effective PermitRootLogin value", excerpt: "permitrootlogin no" }]} />);
    expect(screen.getByText("sshd -T")).toBeInTheDocument();
    expect(screen.getByText("permitrootlogin no")).toBeInTheDocument();
  });

  it("explains when no evidence exists", () => {
    render(<EvidenceList evidence={[]} />);
    expect(screen.getByText(/No evidence recorded/)).toBeInTheDocument();
  });

  it("renders actual vs expected, recommendation and error", () => {
    render(
      <ResultDetail
        data={{
          rule_id: "SSH-001",
          title: "SSH root login is disabled",
          status: "FAIL",
          severity: "high",
          description: "desc",
          expected: "PermitRootLogin no",
          actual: "PermitRootLogin yes",
          recommendation: "Set PermitRootLogin no.",
          error: null,
          evidence: [],
        }}
      />,
    );
    expect(screen.getByText("PermitRootLogin yes")).toBeInTheDocument();
    expect(screen.getByText("PermitRootLogin no")).toBeInTheDocument();
    expect(screen.getByText(/SecureCheck never applies recommendations automatically/)).toBeInTheDocument();
  });
});

describe("ProgressBar", () => {
  it("clamps values and exposes aria attributes", () => {
    render(<ProgressBar value={140} label="Audit progress" />);
    const bar = screen.getByRole("progressbar", { name: "Audit progress" });
    expect(bar).toHaveAttribute("aria-valuenow", "100");
  });
});
