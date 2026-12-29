import { DownloadOutlined } from "@ant-design/icons";
import { Alert, Button, Drawer, Skeleton, Tag, Typography } from "antd";
import { useEffect, useState } from "react";

import { fetchRuntimeV3Artifact } from "../api";
import { useI18n } from "../i18n";
import type { RuntimeV3Artifact } from "../types/runtime-v3";
import { MarkdownView } from "./markdown-view";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

const MAX_TEXT_PREVIEW_BYTES = 256 * 1024;
const MAX_EMBEDDED_PREVIEW_BYTES = 8 * 1024 * 1024;

type PreviewMode = "markdown" | "json" | "text" | "image" | "pdf" | "oversize" | "binary";

interface PreviewState {
  loading: boolean;
  error: string;
  mode: PreviewMode;
  text: string;
  objectUrl: string;
}

const INITIAL_STATE: PreviewState = {
  loading: false,
  error: "",
  mode: "binary",
  text: "",
  objectUrl: "",
};

function normalizedMediaType(value: string): string {
  return String(value || "").split(";", 1)[0].trim().toLowerCase();
}

function isMarkdownArtifact(mediaType: string, filename: string): boolean {
  return mediaType === "text/markdown"
    || mediaType === "text/x-markdown"
    || /\.(?:md|markdown)$/i.test(filename);
}

function isJsonArtifact(mediaType: string, filename: string): boolean {
  return mediaType === "application/json" || mediaType.endsWith("+json") || /\.json$/i.test(filename);
}

function decodeText(bytes: Uint8Array): string | null {
  const sample = bytes.subarray(0, Math.min(bytes.length, 4096));
  let controlBytes = 0;
  for (const byte of sample) {
    if (byte === 0 || byte < 9 || (byte > 13 && byte < 32)) controlBytes += 1;
  }
  if (sample.length && controlBytes / sample.length > 0.02) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function formattedJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return "";
  }
}

export function ArtifactPreviewDrawer({
  open,
  runId,
  artifact,
  onClose,
  onDownload,
  downloading = false,
}: {
  open: boolean;
  runId: string;
  artifact: RuntimeV3Artifact | null;
  onClose: () => void;
  onDownload: (artifactId: string) => void;
  downloading?: boolean;
}) {
  const { L } = useI18n();
  const [preview, setPreview] = useState<PreviewState>(INITIAL_STATE);

  useEffect(() => {
    if (!open || !artifact || !runId) {
      setPreview(INITIAL_STATE);
      return undefined;
    }
    const controller = new AbortController();
    let cancelled = false;
    const mediaType = normalizedMediaType(artifact.media_type);
    const embedded = mediaType.startsWith("image/") || mediaType === "application/pdf";
    if (artifact.size > (embedded ? MAX_EMBEDDED_PREVIEW_BYTES : MAX_TEXT_PREVIEW_BYTES)) {
      setPreview({ ...INITIAL_STATE, mode: "oversize" });
      return () => controller.abort();
    }
    setPreview({ ...INITIAL_STATE, loading: true });
    void fetchRuntimeV3Artifact(runId, artifact.artifact_id, controller.signal)
      .then(async (downloaded) => {
        if (cancelled) return;
        const effectiveMediaType = normalizedMediaType(downloaded.mediaType || artifact.media_type);
        if (effectiveMediaType.startsWith("image/") || effectiveMediaType === "application/pdf") {
          if (downloaded.blob.size > MAX_EMBEDDED_PREVIEW_BYTES) {
            setPreview({ ...INITIAL_STATE, mode: "oversize" });
            return;
          }
          setPreview({
            ...INITIAL_STATE,
            mode: effectiveMediaType === "application/pdf" ? "pdf" : "image",
            objectUrl: URL.createObjectURL(downloaded.blob),
          });
          return;
        }
        const bytes = new Uint8Array(await downloaded.blob.arrayBuffer());
        const text = decodeText(bytes);
        if (text === null) {
          setPreview({ ...INITIAL_STATE, mode: "binary" });
          return;
        }
        if (isMarkdownArtifact(effectiveMediaType, downloaded.filename)) {
          setPreview({ ...INITIAL_STATE, mode: "markdown", text });
          return;
        }
        if (isJsonArtifact(effectiveMediaType, downloaded.filename)) {
          const pretty = formattedJson(text);
          setPreview({ ...INITIAL_STATE, mode: "json", text: pretty || text });
          return;
        }
        setPreview({ ...INITIAL_STATE, mode: "text", text });
      })
      .catch((error: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setPreview({
          ...INITIAL_STATE,
          error: error instanceof Error ? error.message : L("v43.reports.artifact.previewFailed"),
        });
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [artifact, L, open, runId]);

  useEffect(() => () => {
    if (preview.objectUrl) URL.revokeObjectURL(preview.objectUrl);
  }, [preview.objectUrl]);

  if (!artifact) return null;
  const mediaLabel = preview.mode === "markdown"
    ? L("v43.reports.artifact.previewMarkdown")
    : preview.mode === "json"
      ? L("v43.reports.artifact.previewJson")
      : preview.mode === "text"
        ? L("v43.reports.artifact.previewText")
        : runtimeV3MediaTypeLabel(L, artifact.media_type || "application/octet-stream");
  const hasText = Boolean(preview.text);
  return (
    <Drawer
      open={open}
      size={820}
      title={L("v43.reports.artifact.previewTitle")}
      destroyOnHidden
      onClose={onClose}
      extra={(
        <Button
          icon={<DownloadOutlined />}
          loading={downloading}
          onClick={() => onDownload(artifact.artifact_id)}
        >
          {L("v43.reports.artifact.previewDownload")}
        </Button>
      )}
    >
      <div className="v43-artifact-preview">
        <div className="v43-artifact-preview-meta">
          <Tag>{mediaLabel}</Tag>
          <Text type="secondary">{formatRuntimeV3Bytes(artifact.size)}</Text>
          {artifact.summary ? <Text type="secondary">{artifact.summary}</Text> : null}
        </div>
        {preview.loading ? <Skeleton active paragraph={{ rows: 8 }} /> : null}
        {preview.error ? <Alert type="error" showIcon title={preview.error} /> : null}
        {!preview.loading && !preview.error && preview.mode === "oversize" ? (
          <Alert type="info" showIcon title={L("v43.reports.artifact.previewOversize")} />
        ) : null}
        {!preview.loading && !preview.error && preview.mode === "binary" ? (
          <Alert type="info" showIcon title={L("v43.reports.artifact.previewBinary")} />
        ) : null}
        {!preview.loading && !preview.error && preview.mode === "markdown" ? (
          hasText ? (
            <MarkdownView markdown={preview.text} className="v43-artifact-preview-markdown" />
          ) : <Text type="secondary">{L("v43.reports.artifact.previewEmpty")}</Text>
        ) : null}
        {!preview.loading && !preview.error && (preview.mode === "json" || preview.mode === "text") ? (
          hasText ? (
            <pre className="v43-artifact-preview-code">{preview.text}</pre>
          ) : <Text type="secondary">{L("v43.reports.artifact.previewEmpty")}</Text>
        ) : null}
        {!preview.loading && !preview.error && preview.mode === "image" && preview.objectUrl ? (
          <img className="v43-artifact-preview-image" src={preview.objectUrl} alt={mediaLabel} />
        ) : null}
        {!preview.loading && !preview.error && preview.mode === "pdf" && preview.objectUrl ? (
          <iframe className="v43-artifact-preview-pdf" title={mediaLabel} src={preview.objectUrl} />
        ) : null}
      </div>
    </Drawer>
  );
}
