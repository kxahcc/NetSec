import ReactMarkdown from "react-markdown";
import rehypeKatex from "rehype-katex";
import remarkGfm from "remark-gfm";
import remarkMath from "remark-math";
import "katex/dist/katex.min.css";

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
    output.push(line);
  }
  return output.join("\n");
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
