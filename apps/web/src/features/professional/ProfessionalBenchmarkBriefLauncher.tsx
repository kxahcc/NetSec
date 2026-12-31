import { CloudUploadOutlined, PlayCircleOutlined } from "@ant-design/icons";
import { Alert, Button, Input, Space, Tag, Typography } from "antd";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { productQueryKeys } from "../../product/product-query-keys";
import { userFacingErrorMessage } from "../../product/error-message";
import type {
  RuntimeV3BenchmarkBriefJob,
  RuntimeV3BenchmarkBriefSubmission,
} from "../../types/runtime-v3";

const { Text } = Typography;

export function ProfessionalBenchmarkBriefLauncher() {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [briefFile, setBriefFile] = useState<File | null>(null);
  const [targetScopes, setTargetScopes] = useState("");
  const [jobId, setJobId] = useState("");

  const submit = useMutation({
    mutationFn: async (execute: boolean) => {
      if (!briefFile) throw new Error(L("runtimeV3.benchmarkBrief.fileRequired"));
      const briefText = await briefFile.text();
      const body: RuntimeV3BenchmarkBriefSubmission = {
        brief_text: briefText,
        target_scopes: targetScopes
          .split(/[\s,;]+/)
          .map((item) => item.trim())
          .filter(Boolean),
        execute,
      };
      return api.createRuntimeV3BenchmarkBrief(body) as Promise<RuntimeV3BenchmarkBriefJob>;
    },
    onSuccess: async (job) => {
      setJobId(job.job_id);
      if (job.status === "running") {
        await queryClient.invalidateQueries({ queryKey: productQueryKeys.projects });
      }
    },
  });

  const jobQuery = useQuery({
    queryKey: ["runtime-v3-benchmark-brief", jobId],
    queryFn: () =>
      api.getRuntimeV3BenchmarkBrief(jobId) as Promise<RuntimeV3BenchmarkBriefJob>,
    enabled: Boolean(jobId),
    refetchInterval: (query) =>
      query.state.data?.status === "running" ? 3000 : false,
    refetchIntervalInBackground: true,
  });

  const job = jobQuery.data || submit.data;

  useEffect(() => {
    if (job?.status === "completed") {
      void queryClient.invalidateQueries({ queryKey: productQueryKeys.projects });
    }
  }, [job?.status, queryClient]);

  const statusLabel = (status: RuntimeV3BenchmarkBriefJob["status"]) => {
    if (status === "compiled") return L("runtimeV3.benchmarkBrief.compiled");
    if (status === "running") return L("runtimeV3.benchmarkBrief.running");
    if (status === "completed") return L("runtimeV3.benchmarkBrief.completed");
    return L("runtimeV3.benchmarkBrief.failedStatus");
  };

  const result = job?.result;
  const challengeCount =
    result && typeof result.challenge_count === "number" ? result.challenge_count : null;
  const completedCount =
    result && typeof result.official_completed_count === "number"
      ? result.official_completed_count
      : null;

  return (
    <div className="r3-package-uploader">
      <Space direction="vertical" size={8} style={{ width: "100%" }}>
        <Text strong>{L("runtimeV3.benchmarkBrief.title")}</Text>
        <Text type="secondary">{L("runtimeV3.benchmarkBrief.hint")}</Text>
        <label className="runtime-v3-file-picker">
          <CloudUploadOutlined />
          <span>{briefFile ? briefFile.name : L("runtimeV3.benchmarkBrief.noFile")}</span>
          <input
            key={briefFile ? briefFile.name : "no-brief-file"}
            type="file"
            accept=".md,.txt,text/markdown,text/plain"
            onChange={(event) => setBriefFile(event.target.files?.[0] || null)}
          />
        </label>
        <Input
          value={targetScopes}
          onChange={(event) => setTargetScopes(event.target.value)}
          placeholder={L("runtimeV3.benchmarkBrief.targetScopesPlaceholder")}
          aria-label={L("runtimeV3.benchmarkBrief.targetScopes")}
        />
        <Space wrap>
          <Button
            loading={submit.isPending}
            disabled={!briefFile}
            onClick={() => submit.mutate(false)}
          >
            {L("runtimeV3.benchmarkBrief.compile")}
          </Button>
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            loading={submit.isPending}
            disabled={!briefFile}
            onClick={() => submit.mutate(true)}
          >
            {L("runtimeV3.benchmarkBrief.execute")}
          </Button>
        </Space>
      </Space>
      {submit.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("runtimeV3.benchmarkBrief.requestFailed")}
          description={userFacingErrorMessage(submit.error, L)}
          className="r3-form-alert"
        />
      ) : null}
      {job ? (
        <Alert
          type={job.status === "failed" ? "error" : job.status === "running" ? "info" : "success"}
          showIcon
          title={
            <Space size={6} wrap>
              <span>{statusLabel(job.status)}</span>
              <Tag>{job.benchmark_id || job.job_id}</Tag>
            </Space>
          }
          description={
            job.error ||
            (challengeCount !== null
              ? L("runtimeV3.benchmarkBrief.resultSummary", {
                  challenges: challengeCount,
                  completed: completedCount ?? "—",
                })
              : job.status === "running"
                ? L("runtimeV3.benchmarkBrief.runningHint")
                : L("runtimeV3.benchmarkBrief.compiledHint"))
          }
          className="r3-form-alert"
        />
      ) : null}
    </div>
  );
}
