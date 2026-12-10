import type { ConnectionStatus, MeResponse, ProviderKind, Workspace } from "@red2pr/ts-client";
import { useQuery } from "@tanstack/react-query";
import React, { useState } from "react";
import { useRed2PrApi } from "../../shared/api";
import { useI18n } from "../../shared/i18n";
import { StatusGlyph } from "../../shared/ui";

type GlyphKind = "check" | "warn" | "error" | "info" | "clock" | "lock" | "offline";
import { GitHubIntegrationPanel } from "./GitHubIntegrationPanel";
import { GitLabIntegrationPanel } from "./GitLabIntegrationPanel";
import { RelayConfigCard } from "./RelayConfigCard";

export interface IntegrationsPageProps {
  readonly workspace: Workspace;
  readonly me: MeResponse;
}

export interface ProviderHealth {
  readonly label: string;
  readonly glyph: GlyphKind;
  readonly tone: string;
}

export function healthFromStatuses(statuses: readonly ConnectionStatus[]): ProviderHealth {
  if (statuses.length === 0) {
    return { label: "Not connected", glyph: "clock", tone: "red2pr-tone-neutral" };
  }
  // Usable connections win: an old revoked/attention connection must not
  // mask an active ready one on the same provider tab.
  if (statuses.some((status) => status === "ready")) {
    return { label: "Connected", glyph: "check", tone: "red2pr-tone-success" };
  }
  if (statuses.some((status) => status === "degraded" || status === "unsupported")) {
    return { label: "Attention needed", glyph: "warn", tone: "red2pr-tone-warning" };
  }
  if (statuses.some((status) => status === "checking")) {
    return { label: "Checking", glyph: "clock", tone: "red2pr-tone-neutral" };
  }
  if (statuses.some((status) => status === "revoked")) {
    return { label: "Connection revoked", glyph: "error", tone: "red2pr-tone-danger" };
  }
  return { label: "Not configured", glyph: "clock", tone: "red2pr-tone-neutral" };
}

function ProviderHealthBadge({ provider, workspaceSlug }: { readonly provider: ProviderKind; readonly workspaceSlug: string }): React.JSX.Element {
  const api = useRed2PrApi();
  // Share the panels' exact query keys and response shapes so the badge
  // reads the same cached connections instead of racing a second shape.
  const query = useQuery({
    queryKey: ["workspace", workspaceSlug, "integrations", provider],
    queryFn: async () => {
      const res = await api.listConnections(workspaceSlug, { provider, limit: 50 });
      return provider === "gitlab" ? res.data : res;
    },
    retry: false,
  });
  const payload = query.data as
    | { readonly items?: readonly { readonly status?: ConnectionStatus }[]; readonly data?: { readonly items?: readonly { readonly status?: ConnectionStatus }[] } }
    | undefined;
  const statuses = (payload?.data?.items ?? payload?.items ?? []).map((item) => item.status);
  const health: ProviderHealth = query.isPending
    ? { label: "Checking", glyph: "clock", tone: "red2pr-tone-neutral" }
    : query.isError
      ? { label: "Status unknown", glyph: "warn", tone: "red2pr-tone-warning" }
      : healthFromStatuses(statuses.filter((status): status is ConnectionStatus => status !== undefined));
  return (
    <span className={`red2pr-badge-pill ${health.tone}`}>
      <StatusGlyph kind={health.glyph} />
      <span>{health.label}</span>
    </span>
  );
}

export function IntegrationsPage({ workspace, me }: IntegrationsPageProps): React.JSX.Element {
  const { t } = useI18n();
  const workspaceSlug = workspace.slug ?? workspace.id;
  const [activeProvider, setActiveProvider] = useState<ProviderKind>("github");

  return (
    <div className="red2pr-page-stack" data-testid="integrations-page">
      <div>
        <h1 >{t("integrations.pageTitle")}</h1>
        <p className="red2pr-field-hint" style={{ marginTop: 6 }}>
          {t("integrations.pageSubtitle")}
        </p>
      </div>

      <div className="red2pr-tab-strip" role="group" aria-label="Source control provider adapters">
        <button
          type="button"
          className="red2pr-tab-button"
          aria-pressed={activeProvider === "github"}
          onClick={() => setActiveProvider("github")}
        >
          <span className="red2pr-inline-flex-center">
            <span>{t("integrations.tabGitHub")}</span>
            <ProviderHealthBadge provider="github" workspaceSlug={workspaceSlug} />
          </span>
        </button>
        <button
          type="button"
          className="red2pr-tab-button"
          aria-pressed={activeProvider === "gitlab"}
          onClick={() => setActiveProvider("gitlab")}
        >
          <span className="red2pr-inline-flex-center">
            <span>{t("integrations.tabGitLab")}</span>
            <ProviderHealthBadge provider="gitlab" workspaceSlug={workspaceSlug} />
          </span>
        </button>
      </div>

      {activeProvider === "github" ? (
        <GitHubIntegrationPanel workspace={workspace} me={me} />
      ) : (
        <GitLabIntegrationPanel workspace={workspace} me={me} />
      )}
      <RelayConfigCard workspace={workspace} me={me} />
    </div>
  );
}
