import { useEffect, useMemo, useRef } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { DOC_CATEGORIES, docPath, docsByCategory, getDoc, neighbours, renderMarkdown } from "../lib/docs";
import { EmptyState } from "../components/ui";
import { Icon } from "../components/icons";

export default function DocArticlePage() {
  const { category = "", slug = "" } = useParams();
  const navigate = useNavigate();
  const bodyRef = useRef<HTMLDivElement>(null);
  const doc = getDoc(category, slug);
  const rendered = useMemo(
    () => (doc ? renderMarkdown(doc.body.replace(/^#\s+.*\r?\n/, "")) : { html: "", toc: [] }),
    [doc],
  );
  const { prev, next } = neighbours(category, slug);
  const cat = DOC_CATEGORIES.find((c) => c.id === category);

  // Intercept internal links so documentation navigation stays inside the SPA.
  useEffect(() => {
    const el = bodyRef.current;
    if (!el) return;
    const onClick = (e: MouseEvent) => {
      const target = (e.target as HTMLElement | null)?.closest("a");
      if (!target) return;
      const href = target.getAttribute("href") ?? "";
      if (href.startsWith("/") && !href.startsWith("//")) {
        e.preventDefault();
        navigate(href);
      }
    };
    el.addEventListener("click", onClick);
    return () => el.removeEventListener("click", onClick);
  }, [navigate, rendered.html]);

  if (!doc) {
    return (
      <div className="space-y-4 py-10">
        <EmptyState
          icon="docs"
          title="Documentation article not found"
          description="The requested article does not exist."
          action={<Link to="/docs" className="text-sm font-medium text-accent hover:underline">Documentation index</Link>}
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-1 text-xs text-muted">
        <Link to="/docs" className="hover:text-accent">Docs</Link>
        <span aria-hidden>/</span>
        <span>{cat?.title ?? doc.category}</span>
        <span aria-hidden>/</span>
        <span className="text-fg">{doc.title}</span>
      </nav>

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_220px]">
        <article className="min-w-0">
          <header className="mb-6 border-b border-border pb-5">
            <div className="text-xs font-medium uppercase tracking-wide text-accent">{cat?.title ?? doc.category}</div>
            <h1 className="mt-1 text-2xl font-semibold tracking-tight text-fg">{doc.title}</h1>
            <p className="mt-2 text-sm text-muted">{doc.description}</p>
            <div className="mt-2 text-[11px] text-muted">{doc.readingMinutes} min read</div>
          </header>
          <div ref={bodyRef} className="md-body" dangerouslySetInnerHTML={{ __html: rendered.html }} />

          <nav className="mt-10 grid gap-3 border-t border-border pt-5 sm:grid-cols-2" aria-label="Article navigation">
            {prev ? (
              <Link to={docPath(prev)} className="rounded-lg border border-border p-3 hover:border-accent">
                <div className="flex items-center gap-1 text-[11px] text-muted"><Icon name="chevronLeft" size={12} /> Previous</div>
                <div className="mt-0.5 text-sm font-medium text-fg">{prev.title}</div>
              </Link>
            ) : (
              <span />
            )}
            {next && (
              <Link to={docPath(next)} className="rounded-lg border border-border p-3 text-right hover:border-accent">
                <div className="flex items-center justify-end gap-1 text-[11px] text-muted">Next <Icon name="chevronRight" size={12} /></div>
                <div className="mt-0.5 text-sm font-medium text-fg">{next.title}</div>
              </Link>
            )}
          </nav>
        </article>

        <aside className="hidden lg:block">
          <div className="sticky top-20 space-y-5">
            {rendered.toc.length > 0 && (
              <div>
                <h2 className="text-[11px] font-semibold uppercase tracking-wide text-muted">On this page</h2>
                <ul className="mt-2 space-y-1.5 text-xs">
                  {rendered.toc.map((t) => (
                    <li key={t.id} className={t.level === 3 ? "pl-3" : ""}>
                      <a href={`#${t.id}`} className="text-muted hover:text-accent">{t.text}</a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div>
              <h2 className="text-[11px] font-semibold uppercase tracking-wide text-muted">{cat?.title ?? "Documentation"}</h2>
              <ul className="mt-2 space-y-1.5 text-xs">
                {docsByCategory(doc.category).map((d) => (
                  <li key={d.slug}>
                    {d.slug === doc.slug ? (
                      <span className="font-medium text-accent">{d.title}</span>
                    ) : (
                      <Link to={docPath(d)} className="text-muted hover:text-accent">{d.title}</Link>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
