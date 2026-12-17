import { marked } from "marked";
import DOMPurify from "dompurify";

const RAW = import.meta.glob("../content/docs/*.md", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

export interface DocCategory {
  id: string;
  title: string;
  description: string;
}

export interface DocMeta {
  slug: string;
  category: string;
  title: string;
  description: string;
  order: number;
}

export interface DocEntry extends DocMeta {
  body: string;
  readingMinutes: number;
}

export interface TocEntry {
  id: string;
  text: string;
  level: 2 | 3;
}

export const DOC_CATEGORIES: DocCategory[] = [
  { id: "getting-started", title: "Getting Started", description: "Concepts, installation and a first audit." },
  { id: "concepts", title: "Concepts", description: "Architecture, rules, findings and scoring." },
  { id: "scanning", title: "Scanning", description: "Local and remote SSH targets." },
  { id: "operations", title: "Operations", description: "Reports, security and troubleshooting." },
  { id: "reference", title: "Reference", description: "FAQ and changelog." },
];

const META: DocMeta[] = [
  { slug: "getting-started", category: "getting-started", title: "What SecureCheck does", description: "Product overview: read-only auditing, evidence, findings.", order: 1 },
  { slug: "installation", category: "getting-started", title: "Installation", description: "Docker Compose deployment, health checks and local host scanning modes.", order: 2 },
  { slug: "quickstart", category: "getting-started", title: "Quick Start", description: "From first login to your first report.", order: 3 },
  { slug: "architecture", category: "concepts", title: "Architecture", description: "Components, audit flow, failure handling and data model.", order: 1 },
  { slug: "security-rules", category: "concepts", title: "Security Rules", description: "Rule schema, the 27 built-in rules and the read-only command policy.", order: 2 },
  { slug: "understanding-findings", category: "concepts", title: "Understanding Findings", description: "Finding lifecycle, fields and what findings are not.", order: 3 },
  { slug: "security-score", category: "concepts", title: "Security Score", description: "Weights, formulas and how to read score with coverage.", order: 4 },
  { slug: "local-scanning", category: "scanning", title: "Local Scanning", description: "Container, host and host-filesystem scan scopes.", order: 1 },
  { slug: "remote-ssh-scanning", category: "scanning", title: "Remote SSH Scanning", description: "Target policy, host-key pinning and remote collectors.", order: 2 },
  { slug: "reports", category: "operations", title: "Reports", description: "JSON/PDF export, metadata and audit comparison.", order: 1 },
  { slug: "security", category: "operations", title: "Security", description: "Authentication, RBAC, CSRF, credential protection and SSRF policy.", order: 2 },
  { slug: "troubleshooting", category: "operations", title: "Troubleshooting", description: "Startup failures, 403/429, host-key errors and UNKNOWN results.", order: 3 },
  { slug: "faq", category: "reference", title: "FAQ", description: "Short answers to common questions.", order: 1 },
  { slug: "changelog", category: "reference", title: "Changelog", description: "Release notes for 0.1.0.", order: 2 },
];

function categoryIndex(id: string): number {
  const i = DOC_CATEGORIES.findIndex((c) => c.id === id);
  return i < 0 ? 999 : i;
}

export const DOCS: DocEntry[] = META.map((m) => {
  const body = RAW[`../content/docs/${m.slug}.md`] ?? "";
  const words = body.split(/\s+/).filter(Boolean).length;
  return { ...m, body, readingMinutes: Math.max(1, Math.round(words / 200)) };
}).sort((a, b) => categoryIndex(a.category) - categoryIndex(b.category) || a.order - b.order);

export function docsByCategory(categoryId: string): DocEntry[] {
  return DOCS.filter((d) => d.category === categoryId);
}

export function getDoc(category: string, slug: string): DocEntry | undefined {
  return DOCS.find((d) => d.category === category && d.slug === slug);
}

export function docPath(d: Pick<DocMeta, "category" | "slug">): string {
  return `/docs/${d.category}/${d.slug}`;
}

export function neighbours(category: string, slug: string): { prev?: DocEntry; next?: DocEntry } {
  const idx = DOCS.findIndex((d) => d.category === category && d.slug === slug);
  if (idx < 0) return {};
  return { prev: idx > 0 ? DOCS[idx - 1] : undefined, next: idx < DOCS.length - 1 ? DOCS[idx + 1] : undefined };
}

export function searchDocs(query: string): DocEntry[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  return DOCS.filter(
    (d) =>
      d.title.toLowerCase().includes(q) ||
      d.description.toLowerCase().includes(q) ||
      d.slug.includes(q) ||
      d.body.toLowerCase().includes(q),
  );
}

export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-");
}

export function renderMarkdown(md: string): { html: string; toc: TocEntry[] } {
  const rawHtml = marked.parse(md, { gfm: true, breaks: false, async: false }) as string;
  const purified = DOMPurify.sanitize(rawHtml);
  const parser = new DOMParser();
  const doc = parser.parseFromString(`<div id="root">${purified}</div>`, "text/html");
  const toc: TocEntry[] = [];
  doc.querySelectorAll("h2, h3").forEach((el) => {
    const text = el.textContent ?? "";
    const id = slugify(text) || `section-${toc.length + 1}`;
    el.id = id;
    toc.push({ id, text, level: el.tagName === "H2" ? 2 : 3 });
  });
  doc.querySelectorAll("a").forEach((a) => {
    const href = a.getAttribute("href") ?? "";
    if (/^https?:\/\//i.test(href)) {
      a.setAttribute("target", "_blank");
      a.setAttribute("rel", "noopener noreferrer");
    }
  });
  const root = doc.getElementById("root");
  return { html: root ? root.innerHTML : purified, toc };
}

/** Collect /docs/<category>/<slug> links in a document body (used by tests). */
export function docLinksIn(md: string): { category: string; slug: string }[] {
  const out: { category: string; slug: string }[] = [];
  const re = /\]\((\/docs\/([a-z0-9-]+)\/([a-z0-9-]+))\)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(md)) !== null) {
    out.push({ category: m[2], slug: m[3] });
  }
  return out;
}
