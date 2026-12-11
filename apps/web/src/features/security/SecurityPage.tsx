import { InputControl } from "../../shared/ui";
import { SelectorControl } from "../../shared/ui";
import type { ApiTokenCreateRequest, Workspace } from "@red2pr/ts-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import React, { useEffect, useId, useRef, useState } from "react";
import { Link, useInRouterContext } from "react-router";
import { useRed2PrApi } from "../../shared/api";
import { Button, CodeBlock, ConfirmActionButton, StateView, sanitizeNavigationHref, sanitizeUntrustedText } from "../../shared/ui";
import { isStepUpValid } from "../auth/authHelpers";
import { StepUpDialog } from "../auth/StepUpDialog";
import { generateClientUuidV7 } from "../queues";
import { useI18n } from "../../shared/i18n";
import { analyticsRangeError } from "../analytics/AnalyticsPage";

function WorkspaceNavLink({ to, children }: { readonly to: string; readonly children: React.ReactNode }): React.JSX.Element {
  const inRouter = useInRouterContext();
  if (inRouter) return <Link to={to}>{children}</Link>;
  const safeHref = sanitizeNavigationHref(to);
  return safeHref ? <a href={safeHref}>{children}</a> : <span>{children}</span>;
}

export interface SecurityPageProps {
  readonly workspace: Workspace;
}

const TOKEN_SCOPES: ApiTokenCreateRequest["scopes"] = [
  "notifications:read",
  "notifications:write",
  "repairs:read",
  "repairs:write",
  "integrations:read",
  "integrations:write",
  "events:read",
];

export function SecurityPage({ workspace }: SecurityPageProps): React.JSX.Element {
  const api = useRed2PrApi();
  const { formatDisplayTimestamp } = useI18n();
  const queryClient = useQueryClient();
  const ws = workspace.slug ?? workspace.id;
  const nameId = useId();
  const scopeId = useId();
  const repositoriesId = useId();
  const actionId = useId();
  const correlationId = useId();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiTokenCreateRequest["scopes"]>(["repairs:read"]);
  const [repositoryIds, setRepositoryIds] = useState<string[]>([]);
  const [action, setAction] = useState("");
  const [auditCorrelation, setAuditCorrelation] = useState("");
  const [findingRef, setFindingRef] = useState("");
  const [artifactDigest, setArtifactDigest] = useState("");
  const [reviewerUserId, setReviewerUserId] = useState("");
  const [mitigation, setMitigation] = useState("");
  const [revealedToken, setRevealedToken] = useState<string | null>(null);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const pendingStepUpRetryRef = useRef<(() => void) | null>(null);
  const [auditCursor, setAuditCursor] = useState<string | null>(null);
  const [auditCursorHistory, setAuditCursorHistory] = useState<readonly (string | null)[]>([]);
  const [exportStart, setExportStart] = useState(() => new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10));
  const [exportEnd, setExportEnd] = useState(() => new Date().toISOString().slice(0, 10));
  const [exportFormat, setExportFormat] = useState<"csv" | "json">("csv");
  const [exportDownload, setExportDownload] = useState<{ href: string; filename: string; exportId: string } | null>(null);
  const exportStartId = useId();
  const exportEndId = useId();
  const exportFormatId = useId();
  const exportRangeErrorId = useId();
  const exportRangeError = analyticsRangeError(exportStart, exportEnd);
  const exportRangeValid = exportRangeError === null;

  const me = useQuery({ queryKey: ["auth", "me"], queryFn: () => api.getMe(), retry: false });

  const tokens = useQuery({
    queryKey: ["workspace", ws, "security", "tokens"],
    queryFn: ({ signal }) => api.listApiTokens(ws, { limit: 100 }, { signal }),
    retry: false,
  });
  const repositories = useQuery({
    queryKey: ["workspace", ws, "security", "repositories"],
    queryFn: ({ signal }) => api.listRepositories(ws, { limit: 100 }, { signal }),
    retry: false,
  });
  const audit = useQuery({
    queryKey: ["workspace", ws, "security", "audit", action, auditCorrelation, auditCursor],
    queryFn: ({ signal }) => api.listWorkspaceAudit(
      ws,
      {
        limit: 50,
        action: action.trim() || undefined,
        correlation_id: auditCorrelation.trim() || undefined,
        ...(auditCursor ? { cursor: auditCursor } : {}),
      },
      { signal },
    ),
    retry: false,
  });
  const members = useQuery({
    queryKey: ["workspace", ws, "security", "members"],
    queryFn: ({ signal }) => api.listWorkspaceMembers(ws, { limit: 100 }, { signal }),
    retry: false,
  });
  const modelSecurity = useQuery({
    queryKey: ["workspace", ws, "security", "inference-consent"],
    queryFn: ({ signal }) => api.listWorkspaceModels(ws, { signal }),
    retry: false,
  });
  const exceptions = useQuery({
    queryKey: ["workspace", ws, "security", "release-exceptions"],
    queryFn: ({ signal }) => api.listWorkspaceReleaseExceptions(ws, { signal }),
    retry: false,
  });
  const secretMetadata = useQuery({
    queryKey: ["workspace", ws, "security", "secrets"],
    queryFn: ({ signal }) => api.listWorkspaceSecretMetadata(ws, { signal }),
    retry: false,
  });
  const rotateSecretKeys = useMutation({
    mutationFn: () => api.rotateWorkspaceSecretKeys(ws),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "secrets"] });
      await queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "audit"] });
      await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
    },
  });
  const createToken = useMutation({
    mutationFn: async () => {
      const expiry = new Date(Date.now() + 90 * 86400000).toISOString();
      return api.createApiToken(ws, { name: name.trim(), scopes, repository_ids: repositoryIds, expires_at: expiry });
    },
    onSuccess: async (result) => {
      setRevealedToken(result.data.token);
      setName("");
      await queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "tokens"] });
    },
  });
  const revokeToken = useMutation({
    mutationFn: (tokenId: string) => api.revokeApiToken(ws, tokenId),
    onSuccess: async () => queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "tokens"] }),
  });
  const createException = useMutation({
    mutationFn: () => api.createWorkspaceReleaseException(ws, {
      finding_ref: findingRef.trim(),
      artifact_digest: artifactDigest.trim(),
      security_reviewer_user_id: reviewerUserId,
      mitigation: mitigation.trim(),
      expires_at: new Date(Date.now() + 14 * 86400000).toISOString(),
    }),
    onSuccess: async () => {
      setFindingRef("");
      setArtifactDigest("");
      setReviewerUserId("");
      setMitigation("");
      await queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "release-exceptions"] });
      await queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "audit"] });
    },
  });
  const revokeException = useMutation({
    mutationFn: (exceptionId: string) => api.revokeWorkspaceReleaseException(ws, exceptionId),
    onSuccess: async () => queryClient.invalidateQueries({ queryKey: ["workspace", ws, "security", "release-exceptions"] }),
  });

  const exportHrefRef = useRef<string | null>(null);

  const auditExport = useMutation({
    mutationFn: async () => {
      const created = await api.createWorkspaceReportExport(
        ws,
        {
          kind: "audit",
          format: exportFormat,
          range_start: `${exportStart}T00:00:00Z`,
          range_end: `${exportEnd}T23:59:59Z`,
          filters: {},
        },
        { idempotencyKey: generateClientUuidV7() },
      );
      const downloaded = await api.downloadWorkspaceReportExport(ws, created.data.export_id);
      return {
        href: URL.createObjectURL(downloaded.blob),
        filename: downloaded.filename ?? `red2pr-audit.${exportFormat}`,
        exportId: created.data.export_id,
      };
    },
    onSuccess: (download) => {
      if (exportHrefRef.current) URL.revokeObjectURL(exportHrefRef.current);
      exportHrefRef.current = download.href;
      setExportDownload(download);
    },
  });

  useEffect(() => () => {
    if (exportHrefRef.current) URL.revokeObjectURL(exportHrefRef.current);
  }, []);

  const requireStepUp = (actionToRun: () => void): void => {
    if (!isStepUpValid(me.data?.data.step_up_valid_until)) {
      pendingStepUpRetryRef.current = actionToRun;
      setStepUpOpen(true);
      return;
    }
    actionToRun();
  };

  const requestKeyRotation = (): void => {
    if (!me.data?.data.is_instance_owner) return;
    requireStepUp(() => rotateSecretKeys.mutate());
  };

  const memberName = (userId: string): string => {
    const member = members.data?.data.items.find((item) => item.user_id === userId);
    return member ? sanitizeUntrustedText(member.user?.display_name ?? userId).text : userId;
  };

  return (
    <section className="red2pr-page-stack" data-testid="security-page">
      <header>
        <h1>Security and audit</h1>
        <p>Review verified workspace audit events, scoped API tokens, and retention policy.</p>
      </header>

      <section className="red2pr-surface red2pr-card-section" aria-labelledby="security-grants-title">
        <h2 id="security-grants-title">Workspace grants and consent</h2>
        {members.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {members.isError ? <StateView state="error" title="Workspace grants unavailable" description="Your current role cannot read workspace membership and repository grants." primaryAction={{ label: "Retry", onClick: () => { void members.refetch(); } }} /> : null}
        {members.data ? <ul aria-label="Workspace member grants">
          {members.data.data.items.map((member) => <li key={member.id}>
            {sanitizeUntrustedText(member.user?.display_name ?? member.user_id).text}: {member.role}; {member.repository_grants?.length ?? 0} repository grants.
          </li>)}
        </ul> : null}
        {modelSecurity.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {modelSecurity.isError ? <p role="status">Inference consent status is unavailable to this role.</p> : null}
        {modelSecurity.data ? <p role="status">
          Outbound inference consent: {modelSecurity.data.data.inference_consent_active ? "active" : "not active"}
          {modelSecurity.data.data.active_inference_consent_id
            ? ` · record ${modelSecurity.data.data.active_inference_consent_id}`
            : ""}.
        </p> : null}
        <nav aria-label="Manage workspace grants and consent">
          <ul>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/members`}>Manage workspace roles and repository grants</WorkspaceNavLink></li>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/models`}>Manage outbound inference consent</WorkspaceNavLink></li>
          </ul>
        </nav>
      </section>

      <section className="red2pr-surface red2pr-card-section" aria-labelledby="security-audit-title">
        <h2 id="security-audit-title">Verified audit search</h2>
        <p>Audit results are shown only after the signed external checkpoint and hash chain verify.</p>
        <form className="red2pr-form-stack" onSubmit={(event) => { event.preventDefault(); void audit.refetch(); }}>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={actionId}>Action</label><InputControl id={actionId} className="red2pr-control-input" value={action} maxLength={120} onChange={(event) => { setAuditCursor(null); setAuditCursorHistory([]); setAction(event.target.value); }} /></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={correlationId}>Correlation ID</label><InputControl id={correlationId} className="red2pr-control-input" value={auditCorrelation} maxLength={120} onChange={(event) => { setAuditCursor(null); setAuditCursorHistory([]); setAuditCorrelation(event.target.value); }} /></div>
          <Button label="Search audit" variant="secondary" type="submit" isDisabled={audit.isFetching} />
        </form>
        {audit.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {audit.isError ? <StateView state="error" title="Verified audit unavailable" description="The audit chain or signed checkpoint could not be verified with current access." primaryAction={{ label: "Retry", onClick: () => { void audit.refetch(); } }} /> : null}
        {audit.data?.data.items.length === 0 ? <p role="status">No matching audit events.</p> : null}
        {audit.data?.data.items.length ? <ul aria-label="Verified audit events">
          {audit.data.data.items.map((entry) => <li key={entry.id}>
            <strong>{sanitizeUntrustedText(entry.action).text}</strong>
            <span> · {formatDisplayTimestamp(entry.created_at).localText}</span>
            <p>{sanitizeUntrustedText(entry.target).text}</p>
            <small>Decision: {entry.decision}; correlation: {sanitizeUntrustedText(entry.correlation_id).text}</small>
          </li>)}
        </ul> : null}
        {audit.data?.data.items.length ? <nav className="red2pr-button-row" aria-label="Audit pages"><Button label="Previous page" variant="secondary" isDisabled={auditCursorHistory.length === 0} onClick={() => { setAuditCursor(auditCursorHistory.at(-1) ?? null); setAuditCursorHistory((history) => history.slice(0, -1)); }} /><Button label="Next page" variant="secondary" isDisabled={!audit.data.data.next_cursor} onClick={() => { const next = audit.data.data.next_cursor; if (next) { setAuditCursorHistory((history) => [...history, auditCursor]); setAuditCursor(next); } }} /></nav> : null}
        <h3>Audit export</h3>
        <p className="red2pr-field-hint">Exports are encrypted, expire after 24 hours, and use the access you have now. The range is bounded to 366 days.</p>
        <div className="red2pr-form-grid-3">
          <div className="red2pr-field"><label htmlFor={exportStartId} className="red2pr-field-label">From date (UTC)</label><InputControl id={exportStartId} className="red2pr-control-input" type="date" value={exportStart} aria-invalid={!exportRangeValid} aria-describedby={exportRangeError ? exportRangeErrorId : undefined} onChange={(event) => setExportStart(event.target.value)} /></div>
          <div className="red2pr-field"><label htmlFor={exportEndId} className="red2pr-field-label">To date (UTC)</label><InputControl id={exportEndId} className="red2pr-control-input" type="date" value={exportEnd} aria-invalid={!exportRangeValid} aria-describedby={exportRangeError ? exportRangeErrorId : undefined} onChange={(event) => setExportEnd(event.target.value)} /></div>
          <div className="red2pr-field"><label htmlFor={exportFormatId} className="red2pr-field-label">Format</label><SelectorControl id={exportFormatId} className="red2pr-control-input" value={exportFormat} onChange={(event) => setExportFormat(event.target.value as "csv" | "json")}><option value="csv">CSV</option><option value="json">JSON</option></SelectorControl></div>
        </div>
        {exportRangeError ? <p role="alert" id={exportRangeErrorId}>{exportRangeError}</p> : null}
        <div className="red2pr-button-row"><Button label="Create and download audit export" variant="primary" type="button" isLoading={auditExport.isPending} isDisabled={auditExport.isPending || !exportRangeValid} onClick={() => auditExport.mutate()} /></div>
        {auditExport.isError ? <p role="alert">Audit export could not be created or downloaded with your current access.</p> : null}
        {exportDownload ? <p role="status">Export <code>{exportDownload.exportId}</code> ready. <a href={exportDownload.href} download={exportDownload.filename}>Download {exportDownload.filename}</a></p> : null}
      </section>

      <section className="red2pr-surface red2pr-card-section" aria-labelledby="security-token-title">
        <h2 id="security-token-title">Scoped API tokens</h2>
        <p>Tokens are limited to selected repositories and scopes. Newly issued token material is shown once.</p>
        {tokens.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {tokens.isError ? <StateView state="error" title="Token metadata unavailable" description="Your current role cannot read this token list." primaryAction={{ label: "Retry", onClick: () => { void tokens.refetch(); } }} /> : null}
        {revokeToken.isError ? <p role="alert">Token revocation failed. Confirm your role and retry; the token remains active until revocation succeeds.</p> : null}
        {tokens.data?.data.items.length === 0 ? <p role="status">No API tokens are visible in this workspace.</p> : null}
        {tokens.data?.data.items.map((token) => <article key={token.id}>
          <h3>{sanitizeUntrustedText(token.name).text}</h3>
          <p>Scopes: {token.scopes.join(", ")}; expires {new Date(token.expires_at).toLocaleDateString()}.</p>
          <p>{token.revoked_at ? "Revoked" : "Active"}{token.last_used_at ? ` · last used ${formatDisplayTimestamp(token.last_used_at).localText}` : " · never used"}</p>
          {!token.revoked_at ? <ConfirmActionButton label={`Revoke ${sanitizeUntrustedText(token.name).text}`} variant="secondary" isDisabled={revokeToken.isPending} confirmationTitle={`Revoke ${sanitizeUntrustedText(token.name).text}?`} confirmationDescription="Requests using this token will be denied immediately. Services using it may lose access until you issue and configure a replacement." confirmationActionLabel="Revoke token" onConfirm={() => requireStepUp(() => revokeToken.mutate(token.id))} /> : null}
        </article>)}
        <form className="red2pr-form-stack" onSubmit={(event) => { event.preventDefault(); requireStepUp(() => createToken.mutate()); }}>
          <h3>Issue a 90-day token</h3>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={nameId}>Token name</label><InputControl id={nameId} className="red2pr-control-input" required minLength={1} maxLength={64} value={name} onChange={(event) => setName(event.target.value)} /></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={scopeId}>Scopes</label><SelectorControl id={scopeId} className="red2pr-control-input" multiple value={scopes} onChange={(event) => setScopes(Array.from(event.target.selectedOptions, (option) => option.value as ApiTokenCreateRequest["scopes"][number]))}>{TOKEN_SCOPES.map((scope) => <option key={scope} value={scope}>{scope}</option>)}</SelectorControl></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={repositoriesId}>Repository access</label><SelectorControl id={repositoriesId} className="red2pr-control-input" multiple value={repositoryIds} onChange={(event) => setRepositoryIds(Array.from(event.target.selectedOptions, (option) => option.value))}>{(repositories.data?.data.items ?? []).map((repository) => <option key={repository.id} value={repository.id}>{sanitizeUntrustedText(repository.name).text}</option>)}</SelectorControl></div>
          {repositories.isError ? <p role="alert">Repository grants could not be loaded, so token issuance is disabled.</p> : null}
          <Button label="Issue scoped token" variant="primary" type="submit" isDisabled={createToken.isPending || !name.trim() || scopes.length === 0 || repositoryIds.length === 0 || repositories.isError} isLoading={createToken.isPending} />
          {createToken.isError ? <p role="alert">Token issuance failed. Check your role and selected scopes.</p> : null}
        </form>
        {revealedToken ? <div role="status" className="red2pr-form-stack"><p>Copy this token now. It will not be shown again.</p><CodeBlock code={revealedToken} language="plaintext" hasLanguageLabel={false} hasCopyButton isWrapped size="sm" width="100%" /><Button label="Hide token" variant="secondary" type="button" onClick={() => setRevealedToken(null)} /></div> : null}
      </section>

      <section className="red2pr-surface red2pr-card-section" aria-labelledby="security-exceptions-title">
        <h2 id="security-exceptions-title">High finding exceptions</h2>
        <p>Each exception is bound to one artifact digest, requires two different workspace admins, and expires within 30 days.</p>
        {exceptions.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {exceptions.isError ? <StateView state="error" title="Release exceptions unavailable" description="Your current role cannot read the exception ledger." primaryAction={{ label: "Retry", onClick: () => { void exceptions.refetch(); } }} /> : null}
        {exceptions.data?.data.items.length === 0 ? <p role="status">No release exceptions are recorded.</p> : null}
        {exceptions.data?.data.items.map((exception) => <article key={exception.id}>
          <h3>{sanitizeUntrustedText(exception.finding_ref).text} · High</h3>
          <p>Artifact digest: <code>{exception.artifact_digest}</code></p>
          <p>{sanitizeUntrustedText(exception.mitigation).text}</p>
          <p>Owner: {memberName(exception.owner_user_id)} (<code>{exception.owner_user_id}</code>); reviewer: {memberName(exception.security_reviewer_user_id)} (<code>{exception.security_reviewer_user_id}</code>); expires {formatDisplayTimestamp(exception.expires_at).localText}.</p>
          {exception.revoked_at ? <p>Revoked {formatDisplayTimestamp(exception.revoked_at).localText}.</p> : <ConfirmActionButton label={`Revoke exception ${sanitizeUntrustedText(exception.finding_ref).text}`} variant="secondary" isDisabled={revokeException.isPending} confirmationTitle="Revoke this release exception?" confirmationDescription="The finding will no longer be covered by this temporary release exception." confirmationActionLabel="Revoke exception" onConfirm={() => requireStepUp(() => revokeException.mutate(exception.id))} />}
        </article>)}
        <form className="red2pr-form-stack" onSubmit={(event) => { event.preventDefault(); requireStepUp(() => createException.mutate()); }}>
          <h3>Record a High finding exception</h3>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={`${nameId}-finding`}>Finding reference</label><InputControl id={`${nameId}-finding`} className="red2pr-control-input" required maxLength={128} value={findingRef} onChange={(event) => setFindingRef(event.target.value)} /></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={`${nameId}-digest`}>Artifact SHA-256 digest</label><InputControl id={`${nameId}-digest`} className="red2pr-control-input" required minLength={64} maxLength={64} pattern="[0-9a-f]{64}" value={artifactDigest} onChange={(event) => setArtifactDigest(event.target.value)} /></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={`${nameId}-reviewer`}>Independent security reviewer</label><SelectorControl id={`${nameId}-reviewer`} className="red2pr-control-input" required value={reviewerUserId} onChange={(event) => setReviewerUserId(event.target.value)}><option value="">Select an admin</option>{(members.data?.data.items ?? []).filter((member) => member.role === "admin").map((member) => <option key={member.user_id} value={member.user_id}>{sanitizeUntrustedText(member.user?.display_name ?? member.user_id).text} ({member.user_id})</option>)}</SelectorControl></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={`${nameId}-mitigation`}>Mitigation</label><textarea id={`${nameId}-mitigation`} className="red2pr-control-input" required minLength={20} maxLength={2000} value={mitigation} onChange={(event) => setMitigation(event.target.value)} /></div>
          {members.isError ? <p role="alert">Admin reviewer list could not be loaded, so exception creation is disabled.</p> : null}
          <Button label="Record 14-day High exception" variant="primary" type="submit" isDisabled={createException.isPending || members.isError || !findingRef.trim() || !/^[0-9a-f]{64}$/.test(artifactDigest) || !reviewerUserId || mitigation.trim().length < 20} isLoading={createException.isPending} />
          {createException.isError ? <p role="alert">Exception creation failed. Confirm your admin role, recent MFA step-up, independent reviewer, digest and expiry.</p> : null}
          {revokeException.isError ? <p role="alert">Exception revocation failed. Confirm your admin role and recent MFA step-up.</p> : null}
        </form>
      </section>

      <section className="red2pr-surface red2pr-card-section" aria-labelledby="security-retention-title">
        <h2 id="security-retention-title">Retention and secret handling</h2>
        <p>Baseline retention; deployment configuration may extend these windows within storage budgets.</p>
        <ul>
          <li>Raw provider logs: 7 days.</li>
          <li>Encrypted evidence artifacts: 30 days unless an approved retention policy extends them.</li>
          <li>Delivery and replay tombstones: 90 days.</li>
          <li>Pseudonymous audit proofs: at least 365 days.</li>
        </ul>
        <p>Secret values are never displayed here. Key material remains in the configured external key ring; token revocation takes effect immediately.</p>
        <h3>Secret key metadata</h3>
        {secretMetadata.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {secretMetadata.isError ? <StateView state="error" title="Key metadata unavailable" description="Secret metadata requires workspace admin or auditor access." primaryAction={{ label: "Retry", onClick: () => { void secretMetadata.refetch(); } }} /> : null}
        {secretMetadata.data ? <>
          <p>Active master key version: {secretMetadata.data.data.active_kek_version}. Secret values and references are never returned.</p>
          {secretMetadata.data.data.items.length === 0 ? <p role="status">No workspace secrets are configured.</p> : <ul aria-label="Secret key metadata">
            {secretMetadata.data.data.items.map((item) => <li key={item.id}>
              {item.purpose}: {item.configured ? "configured" : "revoked"}; KEK v{item.kek_version}; last rotated {item.rotated_at ? formatDisplayTimestamp(item.rotated_at).localText : "not recorded"}.
            </li>)}
          </ul>}
        </> : null}
        <div className="red2pr-button-row">
          <Button label="Re-encrypt all secrets with active master key" variant="secondary" isDisabled={!me.data?.data.is_instance_owner || rotateSecretKeys.isPending || secretMetadata.isError} isLoading={rotateSecretKeys.isPending} onClick={requestKeyRotation} />
        </div>
        {rotateSecretKeys.data ? <p role="status">Re-encrypted {rotateSecretKeys.data.data.rotated_count} secret entries with KEK v{rotateSecretKeys.data.data.active_kek_version}.</p> : null}
        {rotateSecretKeys.isError ? <p role="alert">Key rotation failed. Confirm the shared external key file contains the active key and all currently used key versions, and that the current web session has a fresh step-up.</p> : null}
        <nav aria-label="Related security controls">
          <ul>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/members`}>Review workspace members and repository grants</WorkspaceNavLink></li>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/integrations`}>Review provider credentials and grants</WorkspaceNavLink></li>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/notifications`}>Rotate notification signing keys</WorkspaceNavLink></li>
            <li><WorkspaceNavLink to={`/w/${encodeURIComponent(ws)}/models`}>Review and revoke inference consent</WorkspaceNavLink></li>
          </ul>
        </nav>
      </section>
      <StepUpDialog
        isOpen={stepUpOpen}
        mfaEnabled={Boolean(me.data?.data.mfa_enabled)}
        onOpenChange={(nextOpen) => {
          setStepUpOpen(nextOpen);
          if (!nextOpen) pendingStepUpRetryRef.current = null;
        }}
        onVerified={() => {
          const retry = pendingStepUpRetryRef.current;
          pendingStepUpRetryRef.current = null;
          retry?.();
        }}
      />
    </section>
  );
}
