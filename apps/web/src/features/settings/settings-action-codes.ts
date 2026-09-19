/**
 * The control plane's next-step codes, and the copy each one reads as.
 *
 * The system-status card used to receive finished English sentences
 * (`Configure a model provider and API key from Settings before real LLM execution.`) and
 * translate them by matching the sentence in this file -- so the reader's language depended
 * on a regex, and the one sentence with no rule reached a Chinese screen verbatim (the
 * all-checks-passed line).  `flow_state.recommended_actions` moved to the same shape
 * earlier, with `tests/unit/test_flow_state_codes.py` guarding it.
 *
 * One code, one key: `apps/web/scripts/check-settings-actions.mjs` reads the producer's own
 * code list (`SYSTEM_STATUS_ACTION_CODES` in `app_helpers.py`), this table, and both
 * locales, and fails when a code has no phrase, when a phrase is missing from a locale, or
 * when this table names a code the producer no longer emits.
 */
export const SETTINGS_ACTION_LABELS: Record<string, string> = {
  configure_model_provider: "settings.action.configureModel",
  use_postgres_pgvector: "settings.action.postgres",
  enable_embedding_provider: "settings.action.embedding",
  install_missing_kali_tools: "settings.action.installKaliTools",
  create_task_then_validate: "settings.action.createTaskThenValidate",
};
