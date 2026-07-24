import type { Dispatch, SetStateAction } from "react";

import { Badge, Empty, Panel } from "./ui";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import type {
  SkillDiffResponse,
  SkillDraftSummary,
  SkillEvaluationRecord,
  SkillExportResponse,
  SkillRecommendation,
  SkillSummary,
  SkillVersionRecord,
} from "../types";

export interface SkillDraftFormState {
  draftName: string;
  draftTitle: string;
  successLevel: string;
}

export interface SkillLifecycleFormState {
  selectedSkill: string;
  status: string;
  importMarkdown: string;
  evalTechnologies: string;
  evalServices: string;
  evalFamilies: string;
  evalEvidenceRefs: string;
}

export interface SkillVersionState {
  skillName: string;
  versions: SkillVersionRecord[];
  diff?: SkillDiffResponse | null;
}

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function SkillBoardPanel({
  runAction,
  recommendSkills,
  refreshSkillDrafts,
  skillNotice,
  skillRecommendations,
  selectedSkillRefs,
  toggleSkill,
  skillForm,
  setSkillForm,
  skillSuccessLevels,
  generateSkillDraft,
  skillDrafts,
  approveSkillDraft,
  approvedSkills,
  setSkillLifecycleForm,
  exportSelectedSkill,
  evaluateSelectedSkill,
  skillLifecycleForm,
  skillStatuses,
  updateSelectedSkillStatus,
  loadSkillVersions,
  refreshSkillEvaluations,
  importSkillMarkdown,
  lastSkillExport,
  skillEvaluations,
  skillVersionState,
  diffSkillAgainstCurrent,
  rollbackSelectedSkill,
}: {
  runAction: RunAction;
  recommendSkills: () => Promise<unknown> | unknown;
  refreshSkillDrafts: () => Promise<unknown> | unknown;
  skillNotice: string;
  skillRecommendations: SkillRecommendation[];
  selectedSkillRefs: string[];
  toggleSkill: (skillName: string) => void;
  skillForm: SkillDraftFormState;
  setSkillForm: Dispatch<SetStateAction<SkillDraftFormState>>;
  skillSuccessLevels: string[];
  generateSkillDraft: () => Promise<unknown> | unknown;
  skillDrafts: SkillDraftSummary[];
  approveSkillDraft: (draftName: string) => Promise<unknown> | unknown;
  approvedSkills: SkillSummary[];
  setSkillLifecycleForm: Dispatch<SetStateAction<SkillLifecycleFormState>>;
  exportSelectedSkill: (skillName?: string) => Promise<unknown> | unknown;
  evaluateSelectedSkill: (skillName?: string) => Promise<unknown> | unknown;
  skillLifecycleForm: SkillLifecycleFormState;
  skillStatuses: string[];
  updateSelectedSkillStatus: (skillName?: string, status?: string) => Promise<unknown> | unknown;
  loadSkillVersions: (skillName?: string) => Promise<unknown> | unknown;
  refreshSkillEvaluations: (skillName?: string) => Promise<unknown> | unknown;
  importSkillMarkdown: () => Promise<unknown> | unknown;
  lastSkillExport: SkillExportResponse | null;
  skillEvaluations: SkillEvaluationRecord[];
  skillVersionState: SkillVersionState;
  diffSkillAgainstCurrent: (skillName: string, versionId: string) => Promise<unknown> | unknown;
  rollbackSelectedSkill: (skillName: string, versionId: string) => Promise<unknown> | unknown;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);

  return (
    <Panel title={L("Skills", "Skills")} eyebrow={L("可复用经验", "Reusable experience")} span="span-6">
      <div className="button-row">
        <button className="primary" onClick={() => runAction(recommendSkills, L("Skill 推荐失败", "Skill recommendation failed"))}>
          {L("推荐 Skills", "Recommend skills")}
        </button>
        <button onClick={() => runAction(refreshSkillDrafts, L("刷新草稿失败", "Draft refresh failed"))}>
          {L("刷新草稿", "Refresh drafts")}
        </button>
      </div>
      <p className="muted">{skillNotice}</p>

      <h3>{L("推荐结果", "Recommendations")}</h3>
      <div className="card-list">
        {skillRecommendations.length ? (
          skillRecommendations.map((item) => (
            <label className="skill-pick" key={item.skill.name}>
              <input type="checkbox" checked={selectedSkillRefs.includes(item.skill.name)} onChange={() => toggleSkill(item.skill.name)} />
              <span>
                <strong>{item.skill.title || item.skill.name}</strong>
                <small>{item.skill.summary}</small>
                <em>{item.reasons.join(", ")}</em>
              </span>
              <Badge tone="ok">{item.score}</Badge>
            </label>
          ))
        ) : (
          <Empty>{L("暂无推荐 Skill。", "No recommended Skill yet.")}</Empty>
        )}
      </div>

      <h3>{L("沉淀 Skill 草稿", "Distill draft")}</h3>
      <div className="form-grid two-col">
        <label>
          {L("草稿名称", "Draft name")}
          <input value={skillForm.draftName} onChange={(event) => setSkillForm({ ...skillForm, draftName: event.target.value })} />
        </label>
        <label>
          {L("成功层级", "Success level")}
          <select value={skillForm.successLevel} onChange={(event) => setSkillForm({ ...skillForm, successLevel: event.target.value })}>
            {skillSuccessLevels.map((level) => (
              <option key={level} value={level}>
                {level}
              </option>
            ))}
          </select>
        </label>
      </div>
      <button onClick={() => runAction(generateSkillDraft, L("生成 Skill 草稿失败", "Generate Skill draft failed"))}>
        {L("生成 Skill 草稿", "Generate Skill draft")}
      </button>

      <h3>{L("草稿审核", "Drafts")}</h3>
      <div className="card-list">
        {skillDrafts.length ? (
          skillDrafts.map((draft) => (
            <div className="skill-card" key={draft.name}>
              <div>
                <strong>{draft.title || draft.name}</strong>
                <small>{draft.summary}</small>
                <em>{draft.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</em>
              </div>
              <button disabled={!draft.ready_for_review} onClick={() => runAction(() => approveSkillDraft(draft.name), L("批准 Skill 草稿失败", "Approve Skill draft failed"))}>
                {L("批准", "Approve")}
              </button>
            </div>
          ))
        ) : (
          <Empty>{L("暂无草稿。", "No draft yet.")}</Empty>
        )}
      </div>

      <h3>{L("已批准 Skills", "Approved Skills")}</h3>
      <div className="card-list">
        {approvedSkills.length ? (
          approvedSkills.map((skill) => (
            <div className="skill-card" key={skill.name}>
              <div>
                <strong>{skill.title || skill.name}</strong>
                <small>{skill.summary}</small>
                <em>
                  {skill.name}@{skill.version} · {skill.status}
                </em>
              </div>
              <div className="button-row">
                <button
                  className="mini"
                  onClick={() => {
                    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                    runAction(() => exportSelectedSkill(skill.name), L("导出 Skill 失败", "Export Skill failed"));
                  }}
                >
                  export
                </button>
                <button
                  className="mini"
                  onClick={() => {
                    setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                    runAction(() => evaluateSelectedSkill(skill.name), L("评测 Skill 失败", "Evaluate Skill failed"));
                  }}
                >
                  eval
                </button>
              </div>
            </div>
          ))
        ) : (
          <Empty>{L("暂无已批准 Skill。", "No approved Skill yet.")}</Empty>
        )}
      </div>

      <h3>{L("生命周期与离线评测", "Lifecycle & offline eval")}</h3>
      <div className="form-grid two-col">
        <label>
          Skill name
          <input
            value={skillLifecycleForm.selectedSkill}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, selectedSkill: event.target.value })}
          />
        </label>
        <label>
          {L("新状态", "New status")}
          <select value={skillLifecycleForm.status} onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, status: event.target.value })}>
            {skillStatuses.map((status) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </select>
        </label>
        <label>
          Eval technologies
          <input
            value={skillLifecycleForm.evalTechnologies}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalTechnologies: event.target.value })}
          />
        </label>
        <label>
          Eval services
          <input
            value={skillLifecycleForm.evalServices}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalServices: event.target.value })}
          />
        </label>
        <label>
          Eval families
          <input
            value={skillLifecycleForm.evalFamilies}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalFamilies: event.target.value })}
          />
        </label>
        <label>
          Eval evidence refs
          <input
            value={skillLifecycleForm.evalEvidenceRefs}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalEvidenceRefs: event.target.value })}
          />
        </label>
      </div>
      <div className="button-row">
        <button onClick={() => runAction(() => updateSelectedSkillStatus(), L("更新 Skill 状态失败", "Update Skill status failed"))}>
          {L("更新状态", "Update status")}
        </button>
        <button onClick={() => runAction(() => exportSelectedSkill(), L("导出 Skill 失败", "Export Skill failed"))}>Export</button>
        <button onClick={() => runAction(() => evaluateSelectedSkill(), L("评测 Skill 失败", "Evaluate Skill failed"))}>Evaluate</button>
        <button onClick={() => runAction(() => loadSkillVersions(), L("加载 Skill 版本失败", "Load Skill versions failed"))}>Versions</button>
        <button onClick={() => runAction(() => refreshSkillEvaluations(), L("刷新 Skill 评测失败", "Refresh Skill evals failed"))}>
          {L("刷新评测", "Refresh evals")}
        </button>
      </div>
      <label>
        Skill Markdown import/export
        <textarea
          value={skillLifecycleForm.importMarkdown}
          onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, importMarkdown: event.target.value })}
        />
      </label>
      <button onClick={() => runAction(importSkillMarkdown, L("导入 Skill 失败", "Import Skill failed"))}>Import Skill Markdown</button>
      {lastSkillExport ? (
        <p className="muted">
          Last export: {lastSkillExport.skill.name}@{lastSkillExport.skill.version} · {lastSkillExport.markdown_sha256.slice(0, 16)}
        </p>
      ) : null}

      <div className="table-shell compact-table">
        <table>
          <thead>
            <tr>
              <th>Eval</th>
              <th>Skill</th>
              <th>Status</th>
              <th>Checks</th>
            </tr>
          </thead>
          <tbody>
            {skillEvaluations.length ? (
              skillEvaluations.slice(0, 8).map((record) => (
                <tr key={record.eval_id}>
                  <td>
                    {compact(record.eval_id, 24)}
                    <br />
                    <small>{compact(record.created_at, 24)}</small>
                  </td>
                  <td>
                    {record.skill_name}@{record.skill_version}
                  </td>
                  <td>
                    <Badge tone={record.status === "passed" ? "ok" : record.status === "failed" ? "bad" : "warn"}>
                      {record.status} {record.score}
                    </Badge>
                  </td>
                  <td>{record.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</td>
                </tr>
              ))
            ) : (
              <tr>
                <td colSpan={4}>{L("暂无 Skill 评测记录。", "No Skill evaluation record yet.")}</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {skillVersionState.skillName ? (
        <div className="callout subtle">
          <h3>
            {L("Skill 版本历史：", "Skill version history: ")}
            {skillVersionState.skillName}
          </h3>
          <div className="table-shell compact-table">
            <table>
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Status</th>
                  <th>{L("更新时间", "Updated")}</th>
                  <th>{L("动作", "Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {skillVersionState.versions.length ? (
                  skillVersionState.versions.map((version) => (
                    <tr key={version.version_id}>
                      <td>
                        {version.version_id}
                        {version.is_current ? <Badge tone="ok">current</Badge> : null}
                        <br />
                        <small>
                          {version.skill_version} · {version.markdown_sha256.slice(0, 12)}
                        </small>
                      </td>
                      <td>{version.status}</td>
                      <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                      <td>
                        {!version.is_current ? (
                          <>
                            <button
                              className="mini"
                              onClick={() =>
                                runAction(
                                  () => diffSkillAgainstCurrent(skillVersionState.skillName, version.version_id),
                                  L("Skill diff 失败", "Skill diff failed"),
                                )
                              }
                            >
                              diff
                            </button>
                            <button
                              className="mini"
                              onClick={() =>
                                runAction(
                                  () => rollbackSelectedSkill(skillVersionState.skillName, version.version_id),
                                  L("Skill 回滚失败", "Skill rollback failed"),
                                )
                              }
                            >
                              rollback
                            </button>
                          </>
                        ) : (
                          <span className="muted">{L("当前文件", "active file")}</span>
                        )}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4}>{L("暂无 Skill 版本历史。导入或更新一次运行时 Skill 后会创建历史。", "No Skill version history yet. Import or update this runtime Skill once.")}</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {skillVersionState.diff ? <pre className="code-block">{skillVersionState.diff.unified_diff || "No changes."}</pre> : null}
        </div>
      ) : null}
    </Panel>
  );
}
