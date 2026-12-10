import type { MeResponse, Workspace } from "@red2pr/ts-client";
import { useQuery } from "@tanstack/react-query";
import React, { useMemo } from "react";
import { Link } from "react-router";
import { useRed2PrApi } from "../../shared/api";
import { useI18n } from "../../shared/i18n";
import { ProofStatusBadge, StateView, proofStatusProps } from "../../shared/ui";
import { AnalyticsFunnel, AnalyticsSummary, isWorkspaceAnalyticsResponse } from "../analytics/analyticsShared";

export interface OverviewPageProps { readonly workspace: Workspace; readonly me: MeResponse; }

function defaultRange(): { range_start: string; range_end: string } {
  const end = new Date();
  const start = new Date(end.getTime() - 30 * 24 * 60 * 60 * 1000);
  return { range_start: start.toISOString(), range_end: end.toISOString() };
}

const URGENT_REPAIR_STATES = new Set(["awaiting_approval", "blocked", "needs_human", "publish_reconcile"]);

export function OverviewPage({ workspace }: OverviewPageProps): React.JSX.Element {
  const api = useRed2PrApi();
  const { formatDisplayTimestamp } = useI18n();
  const ws = workspace.slug ?? workspace.id;
  const range = useMemo(() => defaultRange(), []);
  const query = useQuery({
    queryKey: ["workspace", ws, "analytics", range],
    queryFn: ({ signal }) => api.getWorkspaceAnalytics(ws, range, { signal }),
    retry: false,
  });
  const urgentRepairsQuery = useQuery({
    queryKey: ["workspace", ws, "overview", "urgent-repairs"],
    queryFn: () => api.listWorkspaceRepairs(ws, { limit: 100 }),
    retry: false,
  });
  const workerReadinessQuery = useQuery({
    queryKey: ["workspace", ws, "overview", "worker-readiness"],
    queryFn: () => api.getWorkspaceWorkerReadiness(ws),
    retry: false,
  });
  const urgentRepairs = (urgentRepairsQuery.data?.data.items ?? []).filter((repair) => URGENT_REPAIR_STATES.has(repair.state));
  const workerReadiness = workerReadinessQuery.data?.data ?? null;
  const analytics = query.data?.data;
  const hasValidAnalytics = isWorkspaceAnalyticsResponse(analytics);
  return (
    <section className="red2pr-page-stack" data-testid="overview-page">
      <header className="red2pr-page-header">
        <div>
          <h1>Workspace overview</h1>
          <p>Repair outcomes and spend across repositories currently visible to you.</p>
        </div>
        <Link className="red2pr-inline-link" to={`/w/${encodeURIComponent(ws)}/analytics`}>Open analytics and exports<span aria-hidden="true"> →</span></Link>
      </header>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="overview-attention-title">
        <h2 id="overview-attention-title">Needs attention</h2>
        {urgentRepairsQuery.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {urgentRepairsQuery.isError ? <StateView state="error" title="Urgent repairs unavailable" description="Repair sessions needing action could not be loaded." primaryAction={{ label: "Retry", onClick: () => { void urgentRepairsQuery.refetch(); } }} /> : null}
        {urgentRepairsQuery.isSuccess && urgentRepairs.length === 0 ? <p role="status">No repairs are waiting for approval, blocked, or reconciling.</p> : null}
        {urgentRepairs.length > 0 ? <>
          <p role="status">{urgentRepairs.length} {urgentRepairs.length === 1 ? "repair needs" : "repairs need"} attention.</p>
          <ul aria-label="Urgent repairs">
            {urgentRepairs.slice(0, 5).map((repair) => (
              <li key={repair.id}>
                <Link to={`/w/${encodeURIComponent(ws)}/repairs/${repair.id}`}>{repair.state.replaceAll("_", " ")} · <code>{repair.id.slice(0, 8)}</code></Link>
                {" · "}<ProofStatusBadge {...proofStatusProps(repair.proof_grade, repair.remote_status)} />
              </li>
            ))}
          </ul>
        </> : null}
        <nav className="red2pr-button-row" aria-label="Overview actions">
          <Link className="red2pr-inline-link" to={`/w/${encodeURIComponent(ws)}/approvals`}>Review approvals →</Link>
          <Link className="red2pr-inline-link" to={`/w/${encodeURIComponent(ws)}/repairs`}>Open repairs →</Link>
          <Link className="red2pr-inline-link" to={`/w/${encodeURIComponent(ws)}/pipelines`}>Open pipelines →</Link>
        </nav>
      </section>
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="overview-workers-title">
        <h2 id="overview-workers-title">Worker readiness</h2>
        {workerReadinessQuery.isPending ? <StateView state="loading" skeletonVariant="list" /> : null}
        {workerReadinessQuery.isError ? <p role="status">Worker readiness is unavailable to this role.</p> : null}
        {workerReadiness ? <p role="status">
          {workerReadiness.ready ? "Sandbox workers are ready" : "Sandbox workers are not ready"}
          {" · "}{workerReadiness.eligible_online_workers} eligible online {workerReadiness.eligible_online_workers === 1 ? "worker" : "workers"}
          {" · "}{workerReadiness.available_profiles.length} available {workerReadiness.available_profiles.length === 1 ? "profile" : "profiles"}
          {workerReadiness.degraded_reason ? <> · {workerReadiness.degraded_reason}</> : null}
        </p> : null}
      </section>
      {hasValidAnalytics && analytics.repository_count === 0 ? (
        <StateView
          state="empty"
          title="Connect a repository to start"
          description="Sync a repository and connect a provider; failing CI runs will then appear here for repair."
          primaryAction={{ label: "Open repositories", href: `/w/${encodeURIComponent(ws)}/repositories` }}
          secondaryAction={{ label: "Connect a provider", href: `/w/${encodeURIComponent(ws)}/integrations` }}
        />
      ) : null}
      {query.isPending ? <StateView state="loading" skeletonVariant="metrics" /> : null}
      {query.isError ? <StateView state="error" title="Overview unavailable" description="Analytics could not be loaded. Your workspace data remains protected." primaryAction={{ label: "Retry", onClick: () => { void query.refetch(); } }} /> : null}
      {query.data && !hasValidAnalytics ? <StateView state="error" title="Overview data unavailable" description="The analytics response was incomplete, so it could not be displayed safely." primaryAction={{ label: "Reload data", onClick: () => { void query.refetch(); } }} /> : null}
      {hasValidAnalytics ? <>
        <p className="red2pr-field-hint" style={{ margin: 0 }}>
          Showing {analytics.repository_count} currently authorized repositories from{" "}
          <time dateTime={analytics.range_start}>{formatDisplayTimestamp(analytics.range_start).localText}</time>{" "}
          to <time dateTime={analytics.range_end}>{formatDisplayTimestamp(analytics.range_end).localText}</time> local time.
          <small className="red2pr-projection-watermark">Projection updated {formatDisplayTimestamp(analytics.watermark).localText}.</small>
        </p>
        <AnalyticsFunnel data={analytics} />
        <AnalyticsSummary data={analytics} />
      </> : null}
    </section>
  );
}
