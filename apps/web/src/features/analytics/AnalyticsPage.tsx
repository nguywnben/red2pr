import type { MeResponse, ReportExportRequest, Workspace } from "@red2pr/ts-client";
import { useMutation, useQuery } from "@tanstack/react-query";
import React, { useEffect, useId, useMemo, useRef, useState } from "react";
import { useRed2PrApi } from "../../shared/api";
import { Button, InputControl, SelectorControl, StateView } from "../../shared/ui";
import { generateClientUuidV7 } from "../queues/QueuesPage";
import { AnalyticsFunnel, AnalyticsSummary, isWorkspaceAnalyticsResponse } from "./analyticsShared";

export interface AnalyticsPageProps { readonly workspace: Workspace; readonly me: MeResponse; }
function dayValue(date: Date): string { return date.toISOString().slice(0, 10); }
export function parseDayMs(value: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const ms = Date.parse(`${value}T00:00:00Z`);
  if (Number.isNaN(ms)) return null;
  // Date.parse rolls impossible dates (e.g. Feb 30) into the next month;
  // a round-trip check rejects them.
  return new Date(ms).toISOString().slice(0, 10) === value ? ms : null;
}
const MAX_RANGE_DAYS = 366;
const END_OF_DAY_OFFSET_MS = 86399000; // 23:59:59 in milliseconds

export function analyticsRangeError(rangeStart: string, rangeEnd: string): string | null {
  const startMs = parseDayMs(rangeStart);
  const endMs = parseDayMs(rangeEnd);
  if (startMs === null || endMs === null) {
    return "Enter valid start and end dates.";
  }
  if (endMs < startMs) {
    return "The end date must be on or after the start date.";
  }
  // The sent range ends at 23:59:59Z on the end day, so mirror the backend
  // bound (end - start > 366 days) against the actual sent timestamps.
  if (endMs + END_OF_DAY_OFFSET_MS - startMs > MAX_RANGE_DAYS * 86400000) {
    return `The selected range exceeds the maximum of ${MAX_RANGE_DAYS} days.`;
  }
  return null;
}

export function AnalyticsPage({ workspace }: AnalyticsPageProps): React.JSX.Element {
  const api = useRed2PrApi();
  const ws = workspace.slug ?? workspace.id;
  const ids = { from: useId(), to: useId(), kind: useId(), format: useId() };
  const [rangeStart, setRangeStart] = useState(() => dayValue(new Date(Date.now() - 30 * 86400000)));
  const [rangeEnd, setRangeEnd] = useState(() => dayValue(new Date()));
  const [kind, setKind] = useState<ReportExportRequest["kind"]>("funnel");
  const [format, setFormat] = useState<ReportExportRequest["format"]>("csv");
  const [exportLink, setExportLink] = useState<{ href: string; filename: string } | null>(null);
  const exportLinkRef = useRef<{ href: string; filename: string } | null>(null);
  const rangeErrorId = useId();
  useEffect(() => () => {
    if (exportLinkRef.current && typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(exportLinkRef.current.href);
    }
    exportLinkRef.current = null;
  }, []);
  const rangeError = analyticsRangeError(rangeStart, rangeEnd);
  const rangeValid = rangeError === null;
  const queryRange = useMemo(() => ({ range_start: `${rangeStart}T00:00:00Z`, range_end: `${rangeEnd}T23:59:59Z` }), [rangeStart, rangeEnd]);
  const query = useQuery({ queryKey: ["workspace", ws, "analytics", queryRange], queryFn: ({ signal }) => api.getWorkspaceAnalytics(ws, queryRange, { signal }), enabled: rangeValid, retry: false });
  const analytics = query.data?.data;
  const hasValidAnalytics = isWorkspaceAnalyticsResponse(analytics);
  const exportMutation = useMutation({
    mutationFn: async () => {
      const body: ReportExportRequest = { kind, format, range_start: queryRange.range_start, range_end: queryRange.range_end, filters: {} };
      const created = await api.createWorkspaceReportExport(ws, body, { idempotencyKey: generateClientUuidV7() });
      const downloaded = await api.downloadWorkspaceReportExport(ws, created.data.export_id);
      return { href: URL.createObjectURL(downloaded.blob), filename: downloaded.filename ?? `red2pr-${kind}.${format}` };
    },
    onSuccess: (link) => {
      if (exportLinkRef.current && typeof URL.revokeObjectURL === "function") {
        URL.revokeObjectURL(exportLinkRef.current.href);
      }
      exportLinkRef.current = link;
      setExportLink(link);
    },
    onError: () => {
      if (exportLinkRef.current && typeof URL.revokeObjectURL === "function") {
        URL.revokeObjectURL(exportLinkRef.current.href);
      }
      exportLinkRef.current = null;
      setExportLink(null);
    },
  });
  return (
    <section className="red2pr-page-stack" data-testid="analytics-page">
      <header className="red2pr-page-header"><div><h1>Analytics and cost ledger</h1><p>Bounded repair funnel, explicit denominators, unknown outcomes and exact currency totals.</p></div></header>
      <form className="red2pr-surface red2pr-card-section red2pr-form-stack" onSubmit={(event) => { event.preventDefault(); void query.refetch(); }}>
        <div className="red2pr-form-grid-2">
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={ids.from}>From date (UTC)</label><InputControl id={ids.from} className="red2pr-control-input" type="date" value={rangeStart} aria-invalid={!rangeValid} aria-describedby={rangeError ? rangeErrorId : undefined} onChange={(event) => setRangeStart(event.target.value)} /></div>
          <div className="red2pr-field"><label className="red2pr-field-label" htmlFor={ids.to}>To date (UTC)</label><InputControl id={ids.to} className="red2pr-control-input" type="date" value={rangeEnd} aria-invalid={!rangeValid} aria-describedby={rangeError ? rangeErrorId : undefined} onChange={(event) => setRangeEnd(event.target.value)} /></div>
        </div>
        <div className="red2pr-button-row">
          <Button label="Apply range (maximum 366 days)" variant="secondary" type="submit" isDisabled={!rangeValid} />
        </div>
      </form>
      {rangeError ? <p role="alert" id={rangeErrorId}>{rangeError}</p> : null}
      {query.isPending ? <StateView state="loading" skeletonVariant="metrics" /> : null}
      {query.isError ? <StateView state="error" title="Analytics unavailable" description="The scoped analytics request failed." primaryAction={{ label: "Retry", onClick: () => { void query.refetch(); } }} /> : null}
      {query.data && !hasValidAnalytics ? <StateView state="error" title="Analytics data unavailable" description="The analytics response was incomplete, so it could not be displayed safely." primaryAction={{ label: "Reload data", onClick: () => { void query.refetch(); } }} /> : null}
      {hasValidAnalytics ? <><AnalyticsFunnel data={analytics} /><AnalyticsSummary data={analytics} /></> : null}
      <section className="red2pr-surface red2pr-card-section" aria-labelledby="report-export-title">
        <h2 id="report-export-title">Safe report export</h2>
        <p>Exports expire after 24 hours, are encrypted at rest, and use the repository access you have now. Proof reports contain artifact digests, never raw CI logs.</p>
        <div className="red2pr-form-grid-2">
          <div className="red2pr-field">
            <label className="red2pr-field-label" htmlFor={ids.kind}>Report type</label>
            <SelectorControl id={ids.kind} value={kind} onChange={(event) => setKind(event.target.value as ReportExportRequest["kind"])}>
              <option value="funnel">Repair funnel</option>
              <option value="usage">Usage ledger</option>
              <option value="proof_summary">Proof report</option>
            </SelectorControl>
          </div>
          <div className="red2pr-field">
            <label className="red2pr-field-label" htmlFor={ids.format}>Format</label>
            <SelectorControl id={ids.format} value={format} onChange={(event) => setFormat(event.target.value as ReportExportRequest["format"])}>
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
            </SelectorControl>
          </div>
        </div>
        <div className="red2pr-button-row">
          <Button label="Create and download export" variant="primary" type="button" isDisabled={exportMutation.isPending || !rangeValid} isLoading={exportMutation.isPending} onClick={() => exportMutation.mutate()} />
        </div>
        {exportMutation.isError ? <p role="alert">Export could not be created or downloaded with your current access.</p> : null}
        {exportLink ? <p role="status"><a href={exportLink.href} download={exportLink.filename}>Download {exportLink.filename}</a></p> : null}
      </section>
    </section>
  );
}
