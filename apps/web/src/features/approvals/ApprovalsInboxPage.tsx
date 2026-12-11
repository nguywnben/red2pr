import { Red2PrApiError, type ApprovalDecisionRequest, type ApprovalInboxEntry, type MeResponse, type Workspace } from "@red2pr/ts-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import React, { useCallback, useId, useMemo, useRef, useState } from "react";

const APPROVAL_STATUSES = ["pending", "approved", "rejected", "expired", "revoked"] as const;
const APPROVAL_STATUS_META: Record<(typeof APPROVAL_STATUSES)[number], { tone: string; glyph: "clock" | "check" | "error" | "lock"; summary: string }> = {
  pending: { tone: "red2pr-tone-warning", glyph: "clock", summary: "" },
  approved: { tone: "red2pr-tone-success", glyph: "check", summary: "This approval is approved and no longer needs a decision." },
  rejected: { tone: "red2pr-tone-danger", glyph: "error", summary: "This approval was rejected and no longer needs a decision." },
  expired: { tone: "red2pr-tone-warning", glyph: "clock", summary: "This approval expired before a decision was recorded." },
  revoked: { tone: "red2pr-tone-neutral", glyph: "lock", summary: "This approval was revoked before a decision was recorded." },
};
import { Link } from "react-router";
import { invalidateWorkspaceQueries, useRed2PrApi } from "../../shared/api";
import { Button, InputControl, SelectorControl, StateView, StatusGlyph, sanitizeUntrustedText } from "../../shared/ui";
import { StepUpDialog, extractAuthProblemSummary } from "../auth";
import { generateClientUuidV7 } from "../queues";
import { useI18n } from "../../shared/i18n";

export interface ApprovalsInboxPageProps {
  readonly workspace: Workspace;
  readonly me: MeResponse;
}

interface DecisionAttempt {
  readonly entry: ApprovalInboxEntry;
  readonly decision: "approve" | "reject";
  readonly key: string;
  readonly reason: string | null;
}

export function ApprovalsInboxPage({ workspace, me }: ApprovalsInboxPageProps): React.JSX.Element {
  const api = useRed2PrApi();
  const { formatDisplayTimestamp } = useI18n();
  const queryClient = useQueryClient();
  const ws = workspace.slug ?? workspace.id;
  const membership = (me.memberships ?? []).find((item) => item.workspace_id === workspace.id);
  const mayDecide = membership?.role === "admin" || membership?.role === "maintainer" || membership?.role === "reviewer";
  const [approvalError, setApprovalError] = useState<string | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [cursorHistory, setCursorHistory] = useState<readonly (string | null)[]>([]);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const retryAfterStepUp = useRef<DecisionAttempt | null>(null);
  const [statusFilter, setStatusFilter] = useState<(typeof APPROVAL_STATUSES)[number]>("pending");
  const [repositoryFilter, setRepositoryFilter] = useState("all");
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const statusFilterId = useId();
  const repositoryFilterId = useId();
  const approvalQuery = useQuery({
    queryKey: ["workspace", ws, "approvals", statusFilter, repositoryFilter, cursor],
    queryFn: () => api.listWorkspaceApprovals(ws, {
      status: statusFilter,
      ...(repositoryFilter !== "all" ? { repository_id: repositoryFilter } : {}),
      limit: 25,
      ...(cursor ? { cursor } : {}),
    }),
  });
  const decisionMutation = useMutation({
    mutationFn: async ({ entry, decision, key, reason }: DecisionAttempt) => {
      const approval = entry.approval;
      const body: ApprovalDecisionRequest = {
        decision,
        reason,
        expected_patch_digest: approval.patch_digest,
        expected_policy_revision: approval.policy_revision,
      };
      return api.decideWorkspaceApproval(ws, approval.id, body, { idempotencyKey: key });
    },
    onSuccess: async () => {
      setApprovalError(null);
      await invalidateWorkspaceQueries(queryClient, ws);
      await approvalQuery.refetch();
    },
    onError: (error, variables) => {
      if (error instanceof Red2PrApiError && error.problem.code === "step_up_required") {
        retryAfterStepUp.current = variables;
        setStepUpOpen(true);
        return;
      }
      setApprovalError(extractAuthProblemSummary(error, "Approval could not be recorded.").detail);
    },
  });
  const entries = useMemo(() => approvalQuery.data?.data.items ?? [], [approvalQuery.data]);
  const repositoriesQuery = useQuery({
    queryKey: ["workspace", ws, "repositories", "approval-lookup"],
    queryFn: () => api.listRepositories(ws, { limit: 100 }),
    retry: false,
  });
  const repoNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const repo of repositoriesQuery.data?.data.items ?? []) {
      if (repo.id && repo.name) map.set(repo.id, sanitizeUntrustedText(repo.name).text);
    }
    const cached = queryClient.getQueriesData<{ data?: { items?: readonly { id: string; name: string }[] } }>({
      queryKey: ["workspace", ws, "repositories"],
    });
    for (const [, payload] of cached) {
      for (const repo of payload?.data?.items ?? []) {
        if (repo.id && repo.name && !map.has(repo.id)) map.set(repo.id, sanitizeUntrustedText(repo.name).text);
      }
    }
    return map;
  }, [queryClient, repositoriesQuery.data, ws]);
  const nextCursor = approvalQuery.data?.data.next_cursor ?? null;
  const showPagination = entries.length > 0 && (cursorHistory.length > 0 || Boolean(nextCursor));
  const decide = useCallback((entry: ApprovalInboxEntry, decision: "approve" | "reject") => {
    if (!me.mfa_enabled) {
      setApprovalError("MFA must be enabled before deciding an approval.");
      return;
    }
    const reason = (reasons[entry.approval.id] ?? "").trim();
    if (decision === "reject" && reason.length === 0) {
      setApprovalError("A reason is required to reject an approval.");
      return;
    }
    setApprovalError(null);
    decisionMutation.mutate({ entry, decision, key: generateClientUuidV7(), reason: reason.length > 0 ? reason : null });
  }, [decisionMutation, me.mfa_enabled, reasons]);

  return <div className="red2pr-page-stack" data-testid="approvals-inbox-page">
    <header className="red2pr-page-header"><div><h1>Approvals</h1><p>Each decision applies to one verified patch, base SHA, target, policy revision, and expiry.</p></div></header>
    <div className="red2pr-filter-panel" aria-label="Approval filters">
      <div className="red2pr-field">
        <label htmlFor={statusFilterId} className="red2pr-field-label">Status</label>
        <SelectorControl id={statusFilterId} value={statusFilter} onChange={(event) => { setCursor(null); setCursorHistory([]); setStatusFilter(event.target.value as (typeof APPROVAL_STATUSES)[number]); }}>
          {APPROVAL_STATUSES.map((status) => <option key={status} value={status}>{status}</option>)}
        </SelectorControl>
      </div>
      <div className="red2pr-field">
        <label htmlFor={repositoryFilterId} className="red2pr-field-label">Repository</label>
        <SelectorControl id={repositoryFilterId} value={repositoryFilter} onChange={(event) => { setCursor(null); setCursorHistory([]); setRepositoryFilter(event.target.value); }}>
          <option value="all">All repositories</option>
          {(repositoriesQuery.data?.data.items ?? []).map((repository) => (
            <option key={repository.id} value={repository.id}>{sanitizeUntrustedText(repository.name).text}</option>
          ))}
        </SelectorControl>
      </div>
    </div>
    {approvalError ? <div role="alert" className="red2pr-inline-alert red2pr-tone-danger">{approvalError}</div> : null}
    {!me.mfa_enabled ? <div role="status" className="red2pr-inline-alert red2pr-tone-warning">Enable MFA in <Link to="/account">Account</Link> before you can decide approvals.</div> : null}
    {approvalQuery.isPending ? <StateView state="loading" skeletonVariant="list" /> : approvalQuery.isError ? <StateView state={approvalQuery.error instanceof Red2PrApiError && approvalQuery.error.status === 403 ? "forbidden" : "error"} title="Approvals could not be loaded" description={approvalQuery.error instanceof Error ? approvalQuery.error.message : "The approval inbox is unavailable."} primaryAction={{ label: "Retry", onClick: () => void approvalQuery.refetch() }} /> : entries.length === 0 ? <StateView state="empty" title={statusFilter === "pending" ? "No pending approvals" : `No ${statusFilter} approvals`} description={statusFilter === "pending" ? "A request appears after a locally verified patch enters a repository with approval policy." : "No approvals match the selected status and repository filters."} /> : <div className="red2pr-page-stack">
      {entries.map((entry) => {
        const approval = entry.approval;
        const busy = decisionMutation.isPending && decisionMutation.variables?.entry.approval.id === approval.id;
        return <article key={approval.id} className="red2pr-surface red2pr-card-section" data-testid={`approval-${approval.id}`}>
          <header className="red2pr-card-header"><div><h2>{entry.scope_description}</h2><p className="red2pr-field-hint">Repair <Link to={`/w/${ws}/repairs/${approval.repair_id}`}>{approval.repair_id.slice(0, 8)}</Link> · {entry.risk_level} risk</p></div><span className={`red2pr-badge-pill ${APPROVAL_STATUS_META[approval.status].tone}`}><StatusGlyph kind={APPROVAL_STATUS_META[approval.status].glyph} />{approval.status}</span></header>
          <dl className="red2pr-kv-grid">
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Approval ID</dt><dd className="red2pr-kv-detail"><code>{approval.id}</code></dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Repository</dt><dd className="red2pr-kv-detail"><code>{repoNameById.get(approval.repository_id) ?? approval.repository_id}</code></dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Base SHA</dt><dd className="red2pr-kv-detail"><code>{approval.base_sha}</code></dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Patch digest</dt><dd className="red2pr-kv-detail"><code>{approval.patch_digest}</code></dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Target</dt><dd className="red2pr-kv-detail"><code>{approval.target_ref}</code></dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Policy revision</dt><dd className="red2pr-kv-detail">{approval.policy_revision}</dd></div>
            <div className="red2pr-kv-item"><dt className="red2pr-kv-term">Expires</dt><dd className="red2pr-kv-detail"><time dateTime={approval.expires_at}>{formatDisplayTimestamp(approval.expires_at).localText}</time></dd></div>
          </dl>
          {entry.sensitive_change ? <p role="note" className="red2pr-tone-warning">Sensitive test/configuration change: the requester cannot approve this request.</p> : null}
          {statusFilter === "pending" && mayDecide ? <div className="red2pr-field"><label htmlFor={`approval-reason-${approval.id}`} className="red2pr-field-label">Decision reason</label><InputControl id={`approval-reason-${approval.id}`} className="red2pr-control-input" value={reasons[approval.id] ?? ""} maxLength={1000} placeholder="Required to reject; optional to approve" onChange={(event) => setReasons((current) => ({ ...current, [approval.id]: event.target.value }))} /></div> : null}
          {entry.decision ? <p role="note">Recorded decision: {entry.decision}{entry.reason ? ` — ${sanitizeUntrustedText(entry.reason).text}` : ""}</p> : null}
          {mayDecide && approval.status === "pending" ? <div className="red2pr-button-row"><Button label="Approve" variant="primary" isLoading={busy && decisionMutation.variables?.decision === "approve"} isDisabled={decisionMutation.isPending || !me.mfa_enabled} onClick={() => decide(entry, "approve")} /><Button label="Reject" variant="secondary" isLoading={busy && decisionMutation.variables?.decision === "reject"} isDisabled={decisionMutation.isPending || !me.mfa_enabled} onClick={() => decide(entry, "reject")} /></div> : approval.status !== "pending" ? <p role="note">{APPROVAL_STATUS_META[approval.status].summary}</p> : <p role="note">Your current workspace role cannot decide this approval.</p>}
        </article>;
      })}
    </div>}
    {showPagination ? <nav className="red2pr-button-row" aria-label="Approval pages"><Button label="Previous page" variant="secondary" isDisabled={cursorHistory.length === 0} onClick={() => { const previous = cursorHistory.at(-1) ?? null; setCursorHistory((items) => items.slice(0, -1)); setCursor(previous); }} /><span className="red2pr-field-hint">Snapshot {formatDisplayTimestamp(approvalQuery.data?.data.snapshot_at ?? new Date().toISOString()).localText}</span><Button label="Next page" variant="secondary" isDisabled={!nextCursor} onClick={() => { if (nextCursor) { setCursorHistory((items) => [...items, cursor]); setCursor(nextCursor); } }} /></nav> : null}
    <StepUpDialog isOpen={stepUpOpen} mfaEnabled={me.mfa_enabled} onOpenChange={(open) => { setStepUpOpen(open); if (!open) retryAfterStepUp.current = null; }} onVerified={() => {
      const attempt = retryAfterStepUp.current;
      retryAfterStepUp.current = null;
      if (attempt) decisionMutation.mutate(attempt);
    }} />
  </div>;
}
