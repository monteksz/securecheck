import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { DOC_CATEGORIES, DOCS, docPath, docsByCategory, searchDocs } from "../lib/docs";
import { PageHeader } from "../components/layout";
import { Card, EmptyState, Input } from "../components/ui";
import { Icon } from "../components/icons";

export default function DocsPage() {
  const [query, setQuery] = useState("");
  const results = useMemo(() => searchDocs(query), [query]);
  const searching = query.trim().length > 0;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Documentation"
        description="How SecureCheck works: installation, scan scopes, rules, findings, scoring, reports, security and troubleshooting. Every article describes behaviour that exists in this build."
      />

      <div className="max-w-md">
        <Input
          aria-label="Search documentation"
          placeholder="Search the documentation…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      {searching ? (
        <Card>
          <div className="border-b border-border px-5 py-3 text-xs text-muted">
            {results.length} result{results.length === 1 ? "" : "s"} for “{query.trim()}”
          </div>
          {results.length === 0 ? (
            <EmptyState
              icon="search"
              title="No matching articles"
              description="Try a different term such as “host key”, “score”, “coverage”, “UNKNOWN” or “report”."
            />
          ) : (
            <ul className="divide-y divide-border/60">
              {results.map((d) => (
                <li key={d.slug}>
                  <Link to={docPath(d)} className="block px-5 py-3.5 hover:bg-raised/50">
                    <div className="flex items-center gap-2 text-sm font-medium text-fg">
                      <Icon name="docs" size={15} />
                      {d.title}
                    </div>
                    <p className="mt-0.5 text-xs text-muted">{d.description}</p>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>
      ) : (
        <div className="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
          {DOC_CATEGORIES.map((cat) => (
            <Card key={cat.id}>
              <div className="border-b border-border px-5 py-4">
                <h2 className="text-sm font-semibold text-fg">{cat.title}</h2>
                <p className="mt-0.5 text-xs text-muted">{cat.description}</p>
              </div>
              <ul className="divide-y divide-border/60">
                {docsByCategory(cat.id).map((d) => (
                  <li key={d.slug}>
                    <Link to={docPath(d)} className="block px-5 py-3 hover:bg-raised/50">
                      <div className="text-sm font-medium text-fg">{d.title}</div>
                      <div className="mt-0.5 text-xs text-muted">{d.description}</div>
                      <div className="mt-1 text-[11px] text-muted/80">{d.readingMinutes} min read</div>
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}

      <p className="text-xs text-muted">
        {DOCS.length} articles · maintained alongside the code; the test suite checks that every registered article file exists
        and that internal links resolve.
      </p>
    </div>
  );
}
