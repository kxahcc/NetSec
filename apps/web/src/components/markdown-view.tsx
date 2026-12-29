import ReactMarkdown from "react-markdown";
import rehypeKatex from "rehype-katex";
import remarkGfm from "remark-gfm";
import remarkMath from "remark-math";
import { useEffect, useState } from "react";
import "katex/dist/katex.min.css";

import { useI18n } from "../i18n";

function normalizeMarkdown(markdown: string, hideLeadingHeading: boolean): string {
  const lines = String(markdown || "").replace(/\r\n?/g, "\n").split("\n");
  const output: string[] = [];
  let fence: string | null = null;
  let sawContent = false;
  let skippedLeadingHeading = false;
  for (const line of lines) {
    const trimmed = line.trimStart();
    const fenceMatch = trimmed.match(/^(`{3,}|~{3,})/);
    if (fenceMatch) {
      const marker = fenceMatch[1][0];
      if (!fence) fence = marker;
      else if (fence === marker) fence = null;
      output.push(line);
      sawContent = true;
      continue;
    }
    if (!fence) {
      if (!sawContent && !skippedLeadingHeading && /^#\s+/.test(trimmed)) {
        skippedLeadingHeading = true;
        if (hideLeadingHeading) continue;
      }
      const displayMath = trimmed.match(/^\$\$(.+?)\$\$\s*$/);
      if (displayMath) {
        output.push("$$", displayMath[1], "$$");
        sawContent = true;
        continue;
      }
    }
    if (trimmed) sawContent = true;
    output.push(
      fence ? line : transformOutsideMarkdownLiterals(line, legacyFormulaToMath),
    );
  }
  return output.join("\n");
}

function legacyFormulaToMath(text: string): string {
  return text
    .replace(
      /(?<![A-Za-z0-9_\\])([A-Za-z][A-Za-z0-9]*)\^\(([^()\n$]{1,40})\)/g,
      (_match, base: string, exponent: string) => `$${base}^{${exponent}}$`,
    )
    .replace(
      /(?<![A-Za-z0-9_\\$])([A-Za-z][A-Za-z0-9]*)\^([A-Za-z0-9]+)/g,
      (_match, base: string, exponent: string) => `$${base}^{${exponent}}$`,
    )
    .replace(
      /(?<![A-Za-z0-9_\\$])([A-Za-z])_([A-Za-z0-9]+)(?![A-Za-z0-9_])/g,
      (_match, base: string, subscript: string) => `$${base}_{${subscript}}$`,
    );
}

function transformOutsideMarkdownLiterals(
  text: string,
  transform: (segment: string) => string,
): string {
  const literal = /(```[\s\S]*?```|~~~[\s\S]*?~~~|`[^`\n]*`|\$\$[\s\S]*?\$\$|\$[^$\n]+\$)/g;
  let output = "";
  let cursor = 0;
  for (const match of text.matchAll(literal)) {
    const index = match.index ?? 0;
    output += transform(text.slice(cursor, index));
    output += match[0];
    cursor = index + match[0].length;
  }
  return output + transform(text.slice(cursor));
}

function wrapLegacyTechnicalTokens(segment: string): string {
  const withCalls = segment.replace(
    /(?<![A-Za-z0-9_`])([A-Za-z_][A-Za-z0-9_.]*\((?:[^()\n]|\([^()\n]*\)){0,120}\)(?:\[[0-9:]+\])?)/g,
    (_match, call: string) => `\`${call}\``,
  );
  return transformOutsideMarkdownLiterals(withCalls, (plain) => plain
    .replace(/(?<![A-Za-z0-9_`])([a-f0-9]{16,64})(?![A-Za-z0-9_`])/gi, (_match, hex: string) => `\`${hex}\``)
    .replace(/(?<![A-Za-z0-9_`])(\d{12,})(?![A-Za-z0-9_`])/g, (_match, digits: string) => `\`${digits}\``));
}

function normalizeExcerptMarkdown(value: string): string {
  const markdown = String(value || "").replace(/\r\n?/g, "\n").trim();
  if (!markdown) return "";
  const hasStructuredMarkdown = /(^|\n)\s*(#{1,6}\s|[-*+]\s|\d+\.\s|```|~~~|\||>)/.test(markdown)
    || /`[^`\n]+`|\$[^$\n]+\$|\[[^\]]+\]\([^)]+\)/.test(markdown);
  let prepared = transformOutsideMarkdownLiterals(markdown, legacyFormulaToMath);
  if (hasStructuredMarkdown) return prepared;
  prepared = transformOutsideMarkdownLiterals(prepared, wrapLegacyTechnicalTokens);
  if (prepared.includes("\n")) {
    return prepared
      .split(/\n+/)
      .map((line) => line.trim())
      .filter(Boolean)
      .join("\n\n");
  }
  if (prepared.length > 240) {
    return prepared.replace(/([.!?。！？])\s+(?=[A-Z\u4e00-\u9fff])/g, "$1\n\n");
  }
  return prepared;
}

export function MarkdownView({
  markdown,
  className = "",
  hideLeadingHeading = false,
}: {
  markdown: string;
  className?: string;
  hideLeadingHeading?: boolean;
}) {
  return (
    <div className={className || undefined}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm, remarkMath]}
        rehypePlugins={[rehypeKatex]}
        components={{
          a: ({ children, ...props }) => (
            <a {...props} target="_blank" rel="noreferrer noopener">
              {children}
            </a>
          ),
          table: ({ children }) => (
            <div className="markdown-table-wrap">
              <table>{children}</table>
            </div>
          ),
        }}
      >
        {normalizeMarkdown(markdown, hideLeadingHeading)}
      </ReactMarkdown>
    </div>
  );
}

export function MarkdownExcerpt({
  markdown,
  className = "",
  collapsible = false,
}: {
  markdown: unknown;
  className?: string;
  collapsible?: boolean;
}) {
  const { L } = useI18n();
  const content = normalizeExcerptMarkdown(String(markdown ?? ""));
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    setExpanded(false);
  }, [content]);
  if (!content) return null;
  const canCollapse = collapsible && content.length > 260;
  return (
    <div className="readable-markdown-shell">
      <div
        className={[
          "readable-markdown",
          canCollapse && !expanded ? "readable-markdown-collapsed" : "",
          className,
        ].filter(Boolean).join(" ")}
      >
        <MarkdownView markdown={content} hideLeadingHeading />
        {canCollapse && !expanded ? <span className="readable-markdown-fade" aria-hidden /> : null}
      </div>
      {canCollapse ? (
        <button
          type="button"
          className="readable-markdown-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded((current) => !current)}
        >
          {expanded ? L("ui.collapseAnalysis") : L("ui.expandAnalysis")}
        </button>
      ) : null}
    </div>
  );
}
