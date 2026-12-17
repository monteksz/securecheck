import { useState } from "react";
import { useRules } from "../lib/queries";
import { CATEGORIES, SEVERITY_ORDER, categoryLabel } from "../lib/format";
import type { Rule } from "../lib/types";
import { PageHeader } from "../components/layout";
import { SeverityBadge, Tag } from "../components/badges";
import { Pagination } from "../components/pagination";
import { Alert, Card, EmptyState, ErrorState, Select, Spinner, Table, Td, Th } from "../components/ui";

const PAGE_SIZE = 50;

export default function RulesPage() {
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const rules = useRules({
    limit: PAGE_SIZE,
    offset,
    category: category || undefined,
    severity: severity || undefined,
  });

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Rules"
        description="Rules are loaded from versioned YAML files and executed by explicitly registered handlers. They are read-only here: SecureCheck exposes no API to edit rules or run code."
      />

      <Alert tone="info" title="How rules work">
        Each rule declares an ID, category, severity, expected state, recommendation and a handler name. The handler is a
        Python function from the scanner's registry — YAML never contains executable code — and every result cites the
        collector output it was derived from.
      </Alert>

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <div className="w-full sm:w-52">
            <Select
              aria-label="Filter by category"
              value={category}
              onChange={(e) => { setCategory(e.target.value); setOffset(0); }}
            >
              <option value="">All categories</option>
              {CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>{c.label}</option>
              ))}
            </Select>
          </div>
          <div className="w-full sm:w-44">
            <Select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => { setSeverity(e.target.value); setOffset(0); }}
            >
              <option value="">All severities</option>
              {SEVERITY_ORDER.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </Select>
          </div>
          <span className="ml-auto text-xs text-muted">{rules.data ? `${rules.data.total} rule${rules.data.total === 1 ? "" : "s"}` : ""}</span>
        </div>

        {rules.isPending ? (
          <Spinner label="Loading rules" />
        ) : rules.isError ? (
          <ErrorState error={rules.error} onRetry={() => rules.refetch()} />
        ) : !rules.data || rules.data.items.length === 0 ? (
          <EmptyState icon="rules" title="No rules match these filters" />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Rule ID</Th>
                  <Th>Name</Th>
                  <Th>Category</Th>
                  <Th>Severity</Th>
                  <Th>Platforms</Th>
                  <Th>Enabled</Th>
                </tr>
              </thead>
              <tbody>
                {rules.data.items.map((r) => (
                  <RuleRow key={r.rule_id} rule={r} expanded={expanded === r.rule_id} onToggle={() => setExpanded(expanded === r.rule_id ? null : r.rule_id)} />
                ))}
              </tbody>
            </Table>
            <Pagination total={rules.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </div>
  );
}

function RuleRow({ rule, expanded, onToggle }: { rule: Rule; expanded: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="cursor-pointer hover:bg-raised/50" onClick={onToggle} aria-expanded={expanded}>
        <Td className="font-mono text-xs text-muted">{rule.rule_id}</Td>
        <Td className="text-sm font-medium text-fg">{rule.name}</Td>
        <Td className="text-xs text-muted">{categoryLabel(rule.category)}</Td>
        <Td><SeverityBadge severity={rule.severity} /></Td>
        <Td className="text-xs text-muted">{rule.platforms.join(", ")}</Td>
        <Td>
          <Tag className={rule.enabled ? "border-emerald-500/40 text-emerald-700 dark:text-emerald-300" : "border-border text-muted"}>
            {rule.enabled ? "enabled" : "disabled"}
          </Tag>
        </Td>
      </tr>
      {expanded && (
        <tr>
          <Td colSpan={6} className="bg-raised/30">
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Description</h3>
                  <p className="mt-1 text-sm leading-6 text-fg/90">{rule.description}</p>
                </div>
                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Expected state</h3>
                  <p className="mt-1 text-sm text-fg/90">{rule.expected}</p>
                </div>
                <div>
                  <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Recommendation</h3>
                  <p className="mt-1 text-sm leading-6 text-fg/90">{rule.recommendation}</p>
                </div>
              </div>
              <dl className="space-y-2 text-xs">
                {[
                  ["Handler", rule.handler],
                  ["Schema version", String(rule.schema_version)],
                  ["Source file", rule.source_file],
                  ["Ruleset hash", rule.ruleset_hash.slice(0, 16) + "…"],
                  ["Check parameters", JSON.stringify(rule.check, null, 2)],
                  ["Last synced", new Date(rule.updated_at).toLocaleString()],
                ].map(([k, v]) => (
                  <div key={k} className="grid grid-cols-[140px_1fr] gap-2">
                    <dt className="text-muted">{k}</dt>
                    <dd className={k === "Check parameters" ? "whitespace-pre-wrap break-words font-mono text-fg" : "break-words font-mono text-fg"}>{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </Td>
        </tr>
      )}
    </>
  );
}
