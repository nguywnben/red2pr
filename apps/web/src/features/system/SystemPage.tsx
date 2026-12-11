import { InputControl } from "../../shared/ui";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import React, { useRef, useState } from "react";
import { useRed2PrApi } from "../../shared/api";
import { Button, ConfirmActionButton, Skeleton, StateView, VStack, sanitizeNavigationHref } from "../../shared/ui";
import { StepUpDialog } from "../auth/StepUpDialog";
import { useI18n } from "../../shared/i18n";

const SUPPORT_FILES = ["health_summary", "doctor_report", "migration_status", "worker_status", "telemetry_snapshot", "recent_redacted_logs"] as const;

export function SystemPage(): React.JSX.Element {
  const api = useRed2PrApi();
  const { formatDisplayTimestamp } = useI18n();
  const queryClient = useQueryClient();
  const status = useQuery({ queryKey: ["system", "status"], queryFn: () => api.getSystemStatus(), retry: false });
  const doctor = useQuery({ queryKey: ["system", "doctor"], queryFn: () => api.getSystemDoctor(), retry: false });
  const me = useQuery({ queryKey: ["auth", "me"], queryFn: () => api.getMe(), retry: false });
  const [maintenanceReason, setMaintenanceReason] = useState("");
  const [selectedFiles, setSelectedFiles] = useState<typeof SUPPORT_FILES[number][]>(["health_summary", "doctor_report", "migration_status", "worker_status"]);
  const [previewDigest, setPreviewDigest] = useState<string | null>(null);
  const [restoreBackupId, setRestoreBackupId] = useState("");
  const [restoreConfirmText, setRestoreConfirmText] = useState("");
  const [backupsCursor, setBackupsCursor] = useState<string | null>(null);
  const [backupsCursorHistory, setBackupsCursorHistory] = useState<readonly (string | null)[]>([]);
  const [reconciliationConfirmed, setReconciliationConfirmed] = useState(false);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const pendingAction = useRef<(() => void) | null>(null);

  const maintenance = useMutation({
    mutationFn: (enabled: boolean) => api.setSystemMaintenance({ enabled, reason: enabled ? maintenanceReason.trim() : "Maintenance disabled by owner.", reconciliation_confirmed: !enabled && reconciliationConfirmed }),
    onSuccess: async () => queryClient.invalidateQueries({ queryKey: ["system"] }),
  });
  const backups = useQuery({
    queryKey: ["system", "backups", backupsCursor],
    queryFn: () => api.listSystemBackups({ limit: 25, ...(backupsCursor ? { cursor: backupsCursor } : {}) }),
    retry: false,
  });
  const backup = useMutation({
    mutationFn: () => api.createSystemBackup({ label: "System screen backup" }),
    onSuccess: async () => {
      setBackupsCursor(null);
      setBackupsCursorHistory([]);
      await queryClient.invalidateQueries({ queryKey: ["system", "backups"] });
    },
  });
  const restoreDryRun = useMutation({
    mutationFn: () => api.dryRunSystemRestore({ backup_id: restoreBackupId.trim() }),
  });
  const restore = useMutation({
    mutationFn: () => {
      const plan = restoreDryRun.data?.data;
      if (!plan || !plan.compatible || !status.data?.data.maintenance_enabled) throw new Error("A compatible plan and maintenance mode are required.");
      return api.restoreSystemBackup({ backup_id: plan.backup_id, manifest_digest: plan.manifest_digest, plan_digest: plan.plan_digest });
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["system"] });
      await queryClient.invalidateQueries({ queryKey: ["auth"] });
    },
  });
  const preview = useMutation({
    mutationFn: () => api.previewSystemSupportBundle(selectedFiles),
    onSuccess: (result) => setPreviewDigest(result.data.manifest_digest),
  });
  const exportBundle = useMutation({
    mutationFn: () => {
      if (!previewDigest) throw new Error("Review the support bundle preview first.");
      return api.createSystemSupportBundle({ manifest_digest: previewDigest, file_ids: selectedFiles, confirm_export: true });
    },
  });

  const runAfterStepUp = (action: () => void): void => {
    pendingAction.current = action;
    setStepUpOpen(true);
  };

  if (status.isError || me.isError) return <section className="red2pr-page-stack"><StateView state="error" title="System status unavailable" description="Sign in as an instance owner and retry." primaryAction={{ label: "Retry", onClick: () => { void status.refetch(); void me.refetch(); } }} /></section>;

  const current = status.data?.data ?? null;
  return (
    <section className="red2pr-page-stack" data-testid="system-page">
      <header className="red2pr-page-header">
        <div>
          <h1>System operations</h1>
          <p>Inspect this Red2PR instance, maintenance state, upgrade compatibility, and redacted support diagnostics.</p>
        </div>
        <Button label="Manage outbound data access" variant="secondary" href="/system/data-sharing" />
      </header>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="system-status-title">
        <h2 id="system-status-title">Instance status</h2>
        {current ? (
          <>
            <p role="status">State: {current.state}; schema: {current.schema_revision}; recovery epoch: {current.recovery_epoch}; PostgreSQL: {current.database_version ?? "unknown"}.</p>
            <ul aria-label="System health checks">{current.checks.map((check) => <li key={check.check_id}>{check.check_id}: {check.state} — {check.summary}</li>)}</ul>
          </>
        ) : (
          <VStack gap={2} width="100%">
            <Skeleton width="68%" height={16} radius={1} index={0} />
            <Skeleton width="52%" height={14} radius={1} index={1} />
          </VStack>
        )}
        <Button label="Refresh diagnostics" onClick={() => { void status.refetch(); void doctor.refetch(); }} />
      </section>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="system-doctor-title">
        <h2 id="system-doctor-title">Doctor diagnostics</h2>
        {doctor.isPending ? (
          <VStack gap={1.5} width="100%">
            <Skeleton width="58%" height={14} radius={1} index={2} />
            <Skeleton width="44%" height={14} radius={1} index={3} />
          </VStack>
        ) : null}
        {doctor.isError ? <p role="status">Doctor diagnostics could not be loaded.</p> : null}
        {doctor.data ? <ul>{doctor.data.data.checks.map((check) => <li key={check.check_id}>{check.check_id}: {check.state} — {check.summary}</li>)}</ul> : null}
      </section>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="system-maintenance-title">
        <h2 id="system-maintenance-title">Maintenance mode</h2>
        {current?.maintenance_enabled && current.maintenance_reason ? <p role="status">Current maintenance reason: {current.maintenance_reason}</p> : null}
        <div className="red2pr-field">
          <label className="red2pr-field-label" htmlFor="system-maintenance-reason">Reason for enabling maintenance</label>
          <InputControl className="red2pr-control-input" id="system-maintenance-reason" minLength={8} maxLength={500} value={maintenanceReason} onChange={(event) => setMaintenanceReason(event.target.value)} />
        </div>
        {current?.maintenance_enabled && current.maintenance_reason?.startsWith("Restore completed;") ? <label><input type="checkbox" checked={reconciliationConfirmed} onChange={(event) => setReconciliationConfirmed(event.target.checked)} /> I have reconciled ambiguous task, publication, and notification effects before resuming writes.</label> : null}
        <ConfirmActionButton label={current?.maintenance_enabled ? "Disable maintenance" : "Enable maintenance"} isDisabled={current === null || maintenance.isPending || (!current.maintenance_enabled && maintenanceReason.trim().length < 8) || (current.maintenance_enabled && current.maintenance_reason?.startsWith("Restore completed;") && !reconciliationConfirmed)} confirmationTitle={current?.maintenance_enabled ? "Disable maintenance mode?" : "Enable maintenance mode?"} confirmationDescription={current?.maintenance_enabled ? "This reopens instance writes. Only continue after reconciling any required external effects." : `This pauses instance writes. Reason: ${maintenanceReason.trim()}`} confirmationActionLabel={current?.maintenance_enabled ? "Disable maintenance" : "Enable maintenance"} confirmationActionVariant="primary" onConfirm={() => runAfterStepUp(() => maintenance.mutate(!current?.maintenance_enabled))} />
        {maintenance.isError ? <p role="alert">Maintenance change failed; current server state was not assumed to change.</p> : null}
      </section>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="system-backup-title">
        <h2 id="system-backup-title">Backups and restore</h2>
        <p>Backups bind a PostgreSQL snapshot to encrypted artifacts and externally trusted signing keys. Restore always starts with a read-only integrity preflight.</p>
        <Button label="Create signed backup" isDisabled={backup.isPending} onClick={() => runAfterStepUp(() => backup.mutate())} />
        {backup.isError ? <p role="alert">Backup could not be created. Check database dump, artifact store, signer, trust and backup-directory configuration.</p> : null}
        {backup.data ? <p role="status">Backup {backup.data.data.id} verified and stored; manifest digest {backup.data.data.manifest_digest}; {backup.data.data.object_count} encrypted objects.</p> : null}
        <h3>Recorded backups</h3>
        {backups.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {backups.isError ? <StateView state="error" title="Backups unavailable" description="Recorded backups could not be loaded." primaryAction={{ label: "Retry", onClick: () => { void backups.refetch(); } }} /> : null}
        {backups.data && backups.data.data.items.length === 0 ? <StateView state="empty" title="No recorded backups" description="Signed backups created on this instance will appear here." /> : null}
        {backups.data && backups.data.data.items.length > 0 ? <ul className="red2pr-page-stack" aria-label="Recorded backups">
          {backups.data.data.items.map((record) => (
            <li key={record.id} className="red2pr-card-section">
              <div className="red2pr-card-header">
                <div>
                  <p><span className="red2pr-badge-pill">{record.state}</span> <time dateTime={record.created_at}>{formatDisplayTimestamp(record.created_at).localText}</time></p>
                  <p>Backup ID: <code>{record.id}</code></p>
                  <p className="red2pr-field-hint">{formatBackupSize(record.size_bytes)} · {record.object_count} encrypted objects{record.manifest_digest ? <> · manifest <code>{record.manifest_digest}</code></> : null}{record.error_code ? <> · error <code>{record.error_code}</code></> : null}</p>
                </div>
                <Button label="Use for restore" variant="secondary" size="sm" isDisabled={record.state !== "succeeded"} onClick={() => { restoreDryRun.reset(); setRestoreBackupId(record.id); setRestoreConfirmText(""); }} />
              </div>
            </li>
          ))}
        </ul> : null}
        {backups.data && backups.data.data.items.length > 0 ? <nav className="red2pr-button-row" aria-label="Backup pages"><Button label="Previous page" variant="secondary" isDisabled={backupsCursorHistory.length === 0} onClick={() => { setBackupsCursor(backupsCursorHistory.at(-1) ?? null); setBackupsCursorHistory((history) => history.slice(0, -1)); }} /><Button label="Next page" variant="secondary" isDisabled={!backups.data.data.next_cursor} onClick={() => { const next = backups.data.data.next_cursor; if (next) { setBackupsCursorHistory((history) => [...history, backupsCursor]); setBackupsCursor(next); } }} /></nav> : null}
        <div className="red2pr-field">
          <label className="red2pr-field-label" htmlFor="restore-backup-id">Backup ID for restore preflight</label>
          <InputControl className="red2pr-control-input" id="restore-backup-id" value={restoreBackupId} onChange={(event) => { restoreDryRun.reset(); setRestoreBackupId(event.target.value); }} autoComplete="off" />
        </div>
        <Button label="Verify restore preflight" isDisabled={restoreDryRun.isPending || restoreBackupId.trim().length === 0} onClick={() => { setRestoreConfirmText(""); restoreDryRun.mutate(); }} />
        {restoreDryRun.data ? <div role="status"><p>Preflight {restoreDryRun.data.data.compatible ? "passed" : "blocked"}; target schema {restoreDryRun.data.data.target_schema_revision}; plan digest <code>{restoreDryRun.data.data.plan_digest}</code>.</p>
          {restoreDryRun.data.data.blockers.length ? <ul aria-label="Restore blockers">{restoreDryRun.data.data.blockers.map((blocker) => <li key={blocker}>{blocker}</li>)}</ul> : null}
          <p>Maintenance mode, recovery epoch rotation, tombstone reapplication and remote reconciliation are required for a restore.</p>
          <div className="red2pr-field">
            <label htmlFor="restore-confirm-text" className="red2pr-field-label">Type the backup ID to confirm restore</label>
            <InputControl className="red2pr-control-input" id="restore-confirm-text" value={restoreConfirmText} onChange={(event) => setRestoreConfirmText(event.target.value)} autoComplete="off" placeholder={restoreDryRun.data.data.backup_id} />
            <p className="red2pr-field-hint">Restore is irreversible and replaces instance state. The typed ID must match the verified backup exactly.</p>
          </div>
          <ConfirmActionButton label="Restore verified backup" variant="primary" confirmationActionVariant="primary" isDisabled={!restoreDryRun.data.data.compatible || !current?.maintenance_enabled || restore.isPending || restoreConfirmText.trim() !== restoreDryRun.data.data.backup_id} confirmationTitle="Restore this backup?" confirmationDescription={`Instance state will be replaced from backup ${restoreDryRun.data.data.backup_id} (plan ${restoreDryRun.data.data.plan_digest}). Maintenance mode must stay enabled until external effects are reconciled.`} confirmationActionLabel="Restore backup" onConfirm={() => runAfterStepUp(() => restore.mutate())} />
        </div> : null}
        {restoreDryRun.isError ? <p role="alert">Restore preflight failed integrity, key availability, or schema compatibility checks.</p> : null}
        {restore.isError ? <p role="alert">Restore did not complete. Keep maintenance enabled and inspect System Doctor before retrying.</p> : null}
        {restore.data ? <p role="status">Restore completed at recovery epoch {restore.data.data.recovery_epoch}. Maintenance remains enabled until external effects are reconciled.</p> : null}
      </section>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="system-support-title">
        <h2 id="system-support-title">Support bundle</h2>
        <p>Preview the exact allowlisted files. Secrets and repository source are excluded. Export requires fresh owner step-up.</p>
        <fieldset className="red2pr-fieldset">
          <legend className="red2pr-field-label">Diagnostic files</legend>
          <div className="red2pr-checkbox-grid">
            {SUPPORT_FILES.map((fileId) => (
              <label key={fileId} className="red2pr-checkbox-label">
                <input type="checkbox" checked={selectedFiles.includes(fileId)} onChange={(event) => {
                  setPreviewDigest(null);
                  setSelectedFiles((currentFiles) => event.target.checked ? [...currentFiles, fileId] : currentFiles.filter((item) => item !== fileId));
                }} />
                <span>{fileId.replaceAll("_", " ")}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <Button label="Preview bundle" isDisabled={preview.isPending || selectedFiles.length === 0} onClick={() => preview.mutate()} />
        {preview.data ? <div role="status"><p>Preview digest: <code>{preview.data.data.manifest_digest}</code></p><p>{preview.data.data.redacted_file_count} files; secrets and repository source excluded.</p>
          <Button label="Create support bundle" isDisabled={exportBundle.isPending} onClick={() => runAfterStepUp(() => exportBundle.mutate())} />
        </div> : null}
        {preview.isError || exportBundle.isError ? <p role="alert">Support bundle operation failed. Review the current diagnostics and retry.</p> : null}
        {exportBundle.data ? <p role="status">Bundle ready until {formatDisplayTimestamp(exportBundle.data.data.expires_at).localText}. {sanitizeNavigationHref(exportBundle.data.data.download_url) ? <a href={sanitizeNavigationHref(exportBundle.data.data.download_url) ?? undefined}>Download bundle</a> : <span>Download link unavailable.</span>}</p> : null}
      </section>
      <StepUpDialog isOpen={stepUpOpen} mfaEnabled={Boolean(me.data?.data.mfa_enabled)} onOpenChange={(open) => { setStepUpOpen(open); if (!open) pendingAction.current = null; }} onVerified={() => { const action = pendingAction.current; pendingAction.current = null; action?.(); }} />
    </section>
  );
}

function formatBackupSize(sizeBytes: number): string {
  if (!Number.isFinite(sizeBytes) || sizeBytes < 0) return "size unknown";
  if (sizeBytes < 1024) return `${sizeBytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = sizeBytes / 1024;
  let unit = units[0] ?? "KiB";
  for (let index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024;
    unit = units[index] ?? unit;
  }
  return `${value.toFixed(1)} ${unit}`;
}

export default SystemPage;
