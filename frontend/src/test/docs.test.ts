import { describe, expect, it } from "vitest";
import { DOCS, DOC_CATEGORIES, docLinksIn, docPath, docsByCategory, getDoc, neighbours, renderMarkdown, searchDocs } from "../lib/docs";

describe("documentation registry", () => {
  it("registers the 14 required articles with unique category/slug pairs", () => {
    expect(DOCS.length).toBe(14);
    const keys = DOCS.map((d) => `${d.category}/${d.slug}`);
    expect(new Set(keys).size).toBe(keys.length);
    const titles = [...DOCS.map((d) => d.title), ...DOC_CATEGORIES.map((c) => c.title)]
      .join(" | ")
      .toLowerCase();
    for (const expected of [
      "getting started", "installation", "quick start", "architecture", "local scanning", "remote ssh scanning",
      "security rules", "understanding findings", "security score", "reports", "security", "troubleshooting",
      "faq", "changelog",
    ]) {
      expect(titles).toContain(expected);
    }
  });

  it("every registered article has a markdown body and a valid category", () => {
    const catIds = DOC_CATEGORIES.map((c) => c.id);
    for (const d of DOCS) {
      expect(catIds, d.slug).toContain(d.category);
      expect(d.body.length, `${d.slug} has no body`).toBeGreaterThan(200);
      expect(d.readingMinutes).toBeGreaterThan(0);
      expect(d.title.length).toBeGreaterThan(0);
    }
  });

  it("all internal documentation links resolve to registered articles", () => {
    for (const d of DOCS) {
      for (const link of docLinksIn(d.body)) {
        expect(getDoc(link.category, link.slug), `${d.slug} links to missing ${link.category}/${link.slug}`).toBeDefined();
      }
    }
  });

  it("categories are non-empty", () => {
    for (const c of DOC_CATEGORIES) {
      expect(docsByCategory(c.id).length, c.id).toBeGreaterThan(0);
    }
    expect(docsByCategory("getting-started").map((d) => d.slug)).toEqual(["getting-started", "installation", "quickstart"]);
  });

  it("provides prev/next navigation in reading order", () => {
    const first = docsByCategory("getting-started")[0];
    const { prev, next } = neighbours(first.category, first.slug);
    expect(prev).toBeUndefined();
    expect(next?.slug).toBe("installation");
    expect(docPath(first)).toBe("/docs/getting-started/getting-started");
  });

  it("search matches title, description and body and ignores blank queries", () => {
    expect(searchDocs("   ")).toEqual([]);
    expect(searchDocs("host key").length).toBeGreaterThan(0);
    expect(searchDocs("coverage").some((d) => d.slug === "security-score")).toBe(true);
    expect(searchDocs("zzzz-not-a-term")).toEqual([]);
  });
});

describe("markdown rendering", () => {
  it("renders headings with ids and a TOC, and sanitizes html", () => {
    const { html, toc } = renderMarkdown("# Title\n\n## First section\n\nSome text.\n\n### Details here\n\n<script>alert(1)</script>\n\n[link](/docs/concepts/architecture)");
    expect(html).toContain("<h2");
    expect(html).toContain("first-section");
    expect(toc.map((t) => t.text)).toEqual(["First section", "Details here"]);
    expect(toc.map((t) => t.level)).toEqual([2, 3]);
    expect(html).not.toContain("<script");
    expect(html).toContain('href="/docs/concepts/architecture"');
  });

  it("external links open in a new tab", () => {
    const { html } = renderMarkdown("[docs](https://example.com/x)");
    expect(html).toContain('target="_blank"');
    expect(html).toContain('rel="noopener noreferrer"');
  });
});
