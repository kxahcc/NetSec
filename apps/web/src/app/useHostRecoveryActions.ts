type AsyncAction = (..._args: unknown[]) => Promise<void>;

/** V2 Host recovery is historical; Runtime V3 checkpoints are managed by the V3 run manager. */
export function useHostRecoveryActions(_input: unknown) {
  const disabled: AsyncAction = async () => undefined;
  return {
    loadHostRunRecovery: disabled,
    loadHostEvidenceSyncDetail: disabled,
    syncHostRunEvidence: disabled,
    prepareResumeHostRun: disabled,
  };
}
