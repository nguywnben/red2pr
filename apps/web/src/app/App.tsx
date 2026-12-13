import { InputControl } from "../shared/ui";
import { Red2PrApiError, type Workspace } from "@red2pr/ts-client";
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import React, {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
  useParams,
} from "react-router";
import { StepUpDialog, extractAuthProblemSummary, isStepUpValid, type AuthProblemSummary } from "../features/auth";
const AccountPage = lazy(() => import("../features/auth").then((module) => ({ default: module.AccountPage })));
const LoginPage = lazy(() => import("../features/auth").then((module) => ({ default: module.LoginPage })));
const AccountRecoveryPage = lazy(() => import("../features/auth").then((module) => ({ default: module.AccountRecoveryPage })));
const OidcCallbackPage = lazy(() => import("../features/auth").then((module) => ({ default: module.OidcCallbackPage })));
const IntegrationsPage = lazy(() => import("../features/integrations").then((module) => ({ default: module.IntegrationsPage })));
const GitHubCallbackRedirectRoute = lazy(() => import("../features/integrations").then((module) => ({ default: module.GitHubCallbackRedirectRoute })));
const AcceptInviteDialog = lazy(() => import("../features/members").then((module) => ({ default: module.AcceptInviteDialog })));
const MembersPage = lazy(() => import("../features/members").then((module) => ({ default: module.MembersPage })));
const AgentsPage = lazy(() => import("../features/agents").then((module) => ({ default: module.AgentsPage })));
const ModelsPage = lazy(() => import("../features/models").then((module) => ({ default: module.ModelsPage })));
const PipelinesPage = lazy(() => import("../features/pipelines").then((module) => ({ default: module.PipelinesPage })));
const QueuesPage = lazy(() => import("../features/queues").then((module) => ({ default: module.QueuesPage })));
const RepositoriesPage = lazy(() => import("../features/repositories").then((module) => ({ default: module.RepositoriesPage })));
const RepositoryDetailPage = lazy(() => import("../features/repositories").then((module) => ({ default: module.RepositoryDetailPage })));
const SetupWizardPage = lazy(() => import("../features/setup").then((module) => ({ default: module.SetupWizardPage })));
const WorkersPage = lazy(() => import("../features/workers").then((module) => ({ default: module.WorkersPage })));
const RepairDetailPage = lazy(() => import("../features/repairs").then((module) => ({ default: module.RepairDetailPage })));
const RepairsListPage = lazy(() => import("../features/repairs").then((module) => ({ default: module.RepairsListPage })));
const ApprovalsInboxPage = lazy(() => import("../features/approvals").then((module) => ({ default: module.ApprovalsInboxPage })));
const TelegramIntentConfirmPage = lazy(() => import("../features/approvals/TelegramIntentConfirmPage").then((module) => ({ default: module.TelegramIntentConfirmPage })));
const McpIntentConfirmPage = lazy(() => import("../features/approvals/McpIntentConfirmPage").then((module) => ({ default: module.McpIntentConfirmPage })));
const PullRequestsPage = lazy(() => import("../features/prs").then((module) => ({ default: module.PullRequestsPage })));
const NotificationsPage = lazy(() => import("../features/notifications").then((module) => ({ default: module.NotificationsPage })));
const AnalyticsPage = lazy(() => import("../features/analytics/AnalyticsPage").then((module) => ({ default: module.AnalyticsPage })));
const SecurityPage = lazy(() => import("../features/security/SecurityPage").then((module) => ({ default: module.SecurityPage })));
const SystemPage = lazy(() => import("../features/system/SystemPage").then((module) => ({ default: module.SystemPage })));
const OverviewPage = lazy(() => import("../features/overview/OverviewPage").then((module) => ({ default: module.OverviewPage })));
import {
  ApiClientProvider,
  invalidateWorkspaceQueries,
  purgeWorkspaceQueries,
  useRed2PrApi,
  useRed2PrTransportConfig,
} from "../shared/api";
import { useWorkspaceSse } from "../shared/events/useWorkspaceSse";
import { I18nProvider, useI18n } from "../shared/i18n";
import { ThemeProvider } from "../shared/theme";
import {
  AppShell,
  Button,
  StateView,
  StatusGlyph,
  sanitizeUntrustedText,
  type WorkspaceNavOption,
} from "../shared/ui";
import { AppErrorBoundary } from "./AppErrorBoundary";

const lastWorkspaceByClient = new WeakMap<QueryClient, string>();

function resolvePreferredWorkspaceSlug(
  queryClient: QueryClient,
  options: readonly WorkspaceNavOption[],
  setupDefaultSlug?: string | null,
): string {
  const stored = lastWorkspaceByClient.get(queryClient) ?? null;
  if (stored && options.some((opt) => opt.slug === stored)) {
    return stored;
  }
  if (setupDefaultSlug && options.some((opt) => opt.slug === setupDefaultSlug)) {
    return setupDefaultSlug;
  }
  return options[0]?.slug ?? setupDefaultSlug ?? "default";
}

function toWorkspaceNavOptions(workspaces: readonly Workspace[] | undefined): WorkspaceNavOption[] {
  return (workspaces ?? []).map((ws) => ({
    slug: ws.slug ?? ws.id,
    name: sanitizeUntrustedText(ws.name).text,
  }));
}

function buildLoginRedirectHref(pathname: string, search: string): string {
  // Bare /account returns race the sign-out navigation to plain /login and can
  // strand re-login on the account page; the default post-login landing
  // (workspace overview, or /account when no workspace exists) applies instead.
  if (pathname === "/account") return "/login";
  const target = `${pathname}${search}`;
  return `/login?next=${encodeURIComponent(target)}`;
}

function WorkspaceSectionOutlet({
  workspace,
  meData,
}: {
  readonly workspace: Workspace;
  readonly meData: NonNullable<Awaited<ReturnType<ReturnType<typeof useRed2PrApi>["getMe"]>>["data"]>;
}): React.JSX.Element {
  const { t } = useI18n();
  return (
    <Routes>
      <Route
        path="overview"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="metrics" />}>
            <OverviewPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="analytics"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="metrics" />}>
            <AnalyticsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="security"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="card" />}>
            <SecurityPage workspace={workspace} />
          </Suspense>
        }
      />
      <Route
        path="members"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <MembersPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="pipelines"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <PipelinesPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route path="failures" element={<Navigate to="../pipelines" replace />} />
      <Route
        path="workers"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <WorkersPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="queues"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <QueuesPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="models"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="card" />}>
            <ModelsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="agents"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="card" />}>
            <AgentsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="repairs"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <RepairsListPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="repairs/:repairId"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="detail" />}>
            <RepairDetailPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="approvals"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <ApprovalsInboxPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="notifications"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="list" />}>
            <NotificationsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="prs"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <PullRequestsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="repositories"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="table" />}>
            <RepositoriesPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="repositories/:repoId"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="detail" />}>
            <RepositoryDetailPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route
        path="integrations"
        element={
          <Suspense fallback={<StateView state="loading" skeletonVariant="card" />}>
            <IntegrationsPage workspace={workspace} me={meData} />
          </Suspense>
        }
      />
      <Route path="connections" element={<Navigate to="../integrations" replace />} />
      <Route
        path="*"
        element={
          <StateView
            state="error"
            title={t("shell.notFoundTitle")}
            description={t("shell.notFoundDescription")}
            primaryAction={{
              label: t("shell.backToOverview"),
              href: `/w/${encodeURIComponent(workspace.slug ?? workspace.id)}/overview`,
            }}
          />
        }
      />
    </Routes>
  );
}

export function WorkspaceRouteShell(): React.JSX.Element {
  const { t } = useI18n();
  const api = useRed2PrApi();
  const transport = useRed2PrTransportConfig();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const params = useParams<{ ws?: string }>();
  const wsParam = params.ws ?? "default";

  const [acceptInviteOpen, setAcceptInviteOpen] = useState(false);
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const pendingBreakGlassSubmitRef = useRef(false);
  const [bgReason, setBgReason] = useState("");
  const [bgDuration, setBgDuration] = useState(30);
  const [bgError, setBgError] = useState<AuthProblemSummary | null>(null);

  const bgReasonId = useId();
  const bgDurationId = useId();

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  const isAuthenticated = meQuery.isSuccess;

  const workspaceQuery = useQuery({
    queryKey: ["workspace", wsParam, "meta"],
    queryFn: () => api.getWorkspace(wsParam),
    enabled: isAuthenticated,
    retry: false,
  });

  const resolvedWorkspace = workspaceQuery.data?.data ?? null;
  const canonicalSlug = resolvedWorkspace ? (resolvedWorkspace.slug ?? resolvedWorkspace.id) : wsParam;

  useEffect(() => {
    if (resolvedWorkspace !== null) {
      lastWorkspaceByClient.set(queryClient, canonicalSlug);
    }
  }, [canonicalSlug, queryClient, resolvedWorkspace]);

  const handleSnapshotRefresh = useCallback(async () => {
    await invalidateWorkspaceQueries(queryClient, canonicalSlug);
    await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
  }, [canonicalSlug, queryClient]);

  const handleSseEvent = useCallback(() => {
    void invalidateWorkspaceQueries(queryClient, canonicalSlug);
  }, [canonicalSlug, queryClient]);

  const sse = useWorkspaceSse({
    workspaceSlug: resolvedWorkspace ? canonicalSlug : null,
    expectedWorkspaceId: resolvedWorkspace?.id ?? null,
    baseUrl: transport.baseUrl,
    fetchImpl: transport.fetchImpl,
    enabled: resolvedWorkspace !== null,
    onEvent: handleSseEvent,
    onSnapshotRefresh: handleSnapshotRefresh,
  });

  useEffect(() => {
    if (sse.state === "forbidden") {
      purgeWorkspaceQueries(queryClient, [
        wsParam,
        canonicalSlug,
        resolvedWorkspace?.id ?? "",
      ]);
      void queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
    }
  }, [canonicalSlug, queryClient, resolvedWorkspace?.id, sse.state, wsParam]);

  const breakGlassMutation = useMutation({
    mutationFn: async () => {
      return api.createBreakGlassGrant(wsParam, {
        reason: bgReason.trim(),
        duration_minutes: bgDuration,
      });
    },
    onSuccess: async () => {
      setBgError(null);
      setBgReason("");
      await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
      await workspaceQuery.refetch();
    },
    onError: (err) => {
      if (err instanceof Red2PrApiError && err.problem.code === "step_up_required") {
        pendingBreakGlassSubmitRef.current = true;
        setStepUpOpen(true);
        return;
      }
      setBgError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const me = meQuery.data?.data ?? null;
  const navOptions = useMemo(() => toWorkspaceNavOptions(me?.workspaces), [me?.workspaces]);

  const handleSelectWorkspace = useCallback(
    (nextSlug: string): void => {
      const subPathMatch = /^\/w\/[^/]+\/(.+)$/.exec(location.pathname);
      const segments = (subPathMatch?.[1] ?? "overview").split("/").filter((segment) => segment.length > 0);
      const knownSections = [
        "overview", "analytics", "security", "members", "pipelines", "workers", "queues",
        "models", "agents", "repairs", "approvals", "notifications", "prs", "repositories", "integrations",
      ];
      // Detail URLs (repairs/:id, repositories/:id) belong to the old workspace and
      // would 404 under the new one; land on the section list instead.
      const head = segments[0] ?? "overview";
      const target = knownSections.includes(head) ? head : "overview";
      const search = segments.length === 1 && target === head ? location.search : "";
      navigate(`/w/${encodeURIComponent(nextSlug)}/${target}${search}`);
    },
    [location.pathname, location.search, navigate],
  );

  if (meQuery.isPending) {
    // Check the session before loading any workspace UI. Keep anonymous visits
    // out of the workspace loading state while the auth guard resolves.
    return <></>;
  }

  if (meQuery.isError || me === null) {
    if (meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401) {
      return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
    }
    const errSummary = extractAuthProblemSummary(meQuery.error, t("state.error.description"));
    return (
      <AppShell activePath={location.pathname} activeWorkspaceSlug={wsParam} sseState="offline">
        <StateView
          state={errSummary.status === null ? "offline" : "error"}
          description={errSummary.detail}
          correlationId={errSummary.correlationId ?? undefined}
          primaryAction={{
            label: "Retry",
            onClick: () => {
              void meQuery.refetch();
            },
          }}
        />
      </AppShell>
    );
  }

  if (sse.state === "unauthorized") {
    return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
  }

  if (sse.state === "forbidden") {
    const fallbackWs = navOptions.find((opt) => opt.slug !== canonicalSlug) ?? null;
    return (
      <AppShell
        activePath={location.pathname}
        activeWorkspaceSlug={wsParam}
        workspaces={navOptions}
        onSelectWorkspace={handleSelectWorkspace}
        isInstanceOwner={me.is_instance_owner}
        sseState="forbidden"
      >
        <div className="red2pr-page-stack" data-testid="workspace-revoked-guard">
          <h1 style={{ margin: 0, fontSize: "1.5rem" }}>{t("workspaceGuard.revokedTitle")}</h1>
          <StateView
            state="forbidden"
            title={t("workspaceGuard.revokedTitle")}
            description={t("workspaceGuard.revokedDesc")}
            primaryAction={
              fallbackWs
                ? {
                    label: t("workspaceGuard.switchToAuthorized", { name: fallbackWs.name }),
                    onClick: () => navigate(`/w/${encodeURIComponent(fallbackWs.slug)}/overview`),
                  }
                : {
                    label: t("workspaceGuard.goToAccount"),
                    onClick: () => navigate("/account"),
                  }
            }
            secondaryAction={
              fallbackWs
                ? {
                    label: t("workspaceGuard.goToAccount"),
                    onClick: () => navigate("/account"),
                  }
                : undefined
            }
          />
        </div>
      </AppShell>
    );
  }

  if (workspaceQuery.isPending) {
    return (
      <AppShell
        activePath={location.pathname}
        activeWorkspaceSlug={wsParam}
        workspaces={navOptions}
        onSelectWorkspace={handleSelectWorkspace}
        isInstanceOwner={me.is_instance_owner}
        sseState="connecting"
      >
        <div className="red2pr-page-stack">
          <StateView state="loading" skeletonVariant="detail" />
        </div>
      </AppShell>
    );
  }

  if (workspaceQuery.isError || resolvedWorkspace === null) {
    if (workspaceQuery.error instanceof Red2PrApiError && workspaceQuery.error.status === 401) {
      return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
    }

    const isAccessDeniedOrMissing =
      workspaceQuery.error instanceof Red2PrApiError &&
      (workspaceQuery.error.status === 404 || workspaceQuery.error.status === 403);
    const errSummary = extractAuthProblemSummary(
      workspaceQuery.error,
      t("workspaceGuard.notFoundOrForbiddenDesc"),
    );
    const firstAuthorized = navOptions[0] ?? null;

    return (
      <AppShell
        activePath={location.pathname}
        activeWorkspaceSlug={wsParam}
        workspaces={navOptions}
        onSelectWorkspace={handleSelectWorkspace}
        isInstanceOwner={me.is_instance_owner}
        sseState={isAccessDeniedOrMissing ? "forbidden" : "offline"}
      >
        <div className="red2pr-page-stack" data-testid="workspace-access-guard">
          <h1 style={{ margin: 0, fontSize: "1.5rem" }}>
            {t("workspaceGuard.notFoundOrForbiddenTitle")}
          </h1>

          <StateView
            state={isAccessDeniedOrMissing ? "forbidden" : "error"}
            title={t("workspaceGuard.notFoundOrForbiddenTitle")}
            description={
              isAccessDeniedOrMissing
                ? t("workspaceGuard.notFoundOrForbiddenDesc")
                : errSummary.detail
            }
            correlationId={errSummary.correlationId ?? undefined}
            primaryAction={
              firstAuthorized
                ? {
                    label: t("workspaceGuard.switchToAuthorized", {
                      name: firstAuthorized.name,
                    }),
                    onClick: () =>
                      navigate(`/w/${encodeURIComponent(firstAuthorized.slug)}/overview`),
                  }
                : {
                    label: t("workspaceGuard.goToAccount"),
                    onClick: () => navigate("/account"),
                  }
            }
            secondaryAction={{
              label: t("members.redeemInviteAction"),
              onClick: () => setAcceptInviteOpen(true),
            }}
          />

          {isAccessDeniedOrMissing && me.is_instance_owner ? (
            <section
              className="red2pr-surface red2pr-card-section"
              aria-labelledby="owner-break-glass-heading"
              data-testid="owner-break-glass-panel"
            >
              <h2 id="owner-break-glass-heading" style={{ margin: "0 0 6px", fontSize: "1.125rem" }}>
                {t("workspaceGuard.ownerBreakGlassTitle")}
              </h2>
              <p className="red2pr-field-hint">{t("workspaceGuard.ownerBreakGlassDesc")}</p>

              <form
                className="red2pr-form-stack"
                onSubmit={(event) => {
                  event.preventDefault();
                  setBgError(null);
                  if (!isStepUpValid(me.step_up_valid_until)) {
                    pendingBreakGlassSubmitRef.current = true;
                    setStepUpOpen(true);
                    return;
                  }
                  breakGlassMutation.mutate();
                }}
                noValidate
              >
                {bgError !== null ? (
                  <div role="alert" className="red2pr-inline-alert red2pr-tone-danger">
                    <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
                      <StatusGlyph kind="error" />
                      <span>{bgError.detail}</span>
                    </div>
                  </div>
                ) : null}

                <div className="red2pr-field">
                  <label htmlFor={bgReasonId} className="red2pr-field-label">
                    {t("workspaceGuard.breakGlassReasonLabel")}
                  </label>
                  <InputControl
                    id={bgReasonId}
                    className="red2pr-control-input"
                    type="text"
                    required
                    minLength={8}
                    maxLength={500}
                    value={bgReason}
                    onChange={(event) => setBgReason(event.target.value)}
                  />
                </div>

                <div className="red2pr-field">
                  <label htmlFor={bgDurationId} className="red2pr-field-label">
                    {t("workspaceGuard.breakGlassDurationLabel")}
                  </label>
                  <InputControl
                    id={bgDurationId}
                    className="red2pr-control-input"
                    type="number"
                    min={5}
                    max={240}
                    required
                    value={bgDuration}
                    onChange={(event) =>
                      setBgDuration(
                        Math.min(240, Math.max(5, Number(event.target.value) || 30)),
                      )
                    }
                  />
                </div>

                <div>
                  <Button
                    label={t("workspaceGuard.breakGlassSubmit")}
                    variant="primary"
                    type="submit"
                    isLoading={breakGlassMutation.isPending}
                    isDisabled={bgReason.trim().length < 8 || breakGlassMutation.isPending}
                  />
                </div>
              </form>
            </section>
          ) : null}

          <AcceptInviteDialog
            isOpen={acceptInviteOpen}
            onOpenChange={setAcceptInviteOpen}
            onAccepted={(membership) => {
              navigate(`/w/${encodeURIComponent(membership.workspace_id)}/members`);
            }}
          />

          <StepUpDialog
            isOpen={stepUpOpen}
            mfaEnabled={me.mfa_enabled}
            onOpenChange={(nextOpen) => {
              if (!nextOpen) {
                pendingBreakGlassSubmitRef.current = false;
              }
              setStepUpOpen(nextOpen);
            }}
            onVerified={() => {
              void queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
              if (pendingBreakGlassSubmitRef.current) {
                pendingBreakGlassSubmitRef.current = false;
                breakGlassMutation.mutate();
              }
            }}
          />
        </div>
      </AppShell>
    );
  }

  return (
    <AppShell
      activePath={location.pathname}
      activeWorkspaceSlug={canonicalSlug}
      workspaces={navOptions}
      onSelectWorkspace={handleSelectWorkspace}
      isInstanceOwner={me.is_instance_owner}
      sseState={sse.state}
    >
      <WorkspaceSectionOutlet workspace={resolvedWorkspace} meData={me} />
    </AppShell>
  );
}

export function AccountRouteShell(): React.JSX.Element {
  const api = useRed2PrApi();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  if (meQuery.isError && meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401) {
    return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
  }

  const navOptions = toWorkspaceNavOptions(meQuery.data?.data.workspaces);
  const defaultSlug = resolvePreferredWorkspaceSlug(queryClient, navOptions);

  return (
    <AppShell
      activePath={location.pathname}
      activeWorkspaceSlug={defaultSlug}
      workspaces={navOptions}
      onSelectWorkspace={(nextSlug) => navigate(`/w/${encodeURIComponent(nextSlug)}/overview`)}
      isInstanceOwner={meQuery.data?.data.is_instance_owner ?? false}
      sseState={undefined}
    >
      <Suspense fallback={<StateView state="loading" skeletonVariant="detail" />}>
        <AccountPage />
      </Suspense>
    </AppShell>
  );
}

export function SystemRouteShell(): React.JSX.Element {
  const { t } = useI18n();
  const api = useRed2PrApi();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  if (meQuery.isError && meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401) {
    return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
  }

  const me = meQuery.data?.data ?? null;
  const navOptions = toWorkspaceNavOptions(me?.workspaces);
  const defaultSlug = resolvePreferredWorkspaceSlug(queryClient, navOptions);
  const shellProps = {
    activePath: location.pathname,
    activeWorkspaceSlug: defaultSlug,
    workspaces: navOptions,
    onSelectWorkspace: (nextSlug: string) => navigate(`/w/${encodeURIComponent(nextSlug)}/overview`),
    isInstanceOwner: me?.is_instance_owner ?? false,
    sseState: undefined,
  };

  if (meQuery.isPending) {
    return (
      <AppShell {...shellProps}>
        <div className="red2pr-page-stack">
          <StateView state="loading" skeletonVariant="detail" />
        </div>
      </AppShell>
    );
  }

  if (me === null) {
    const errSummary = extractAuthProblemSummary(meQuery.error, t("state.error.description"));
    return (
      <AppShell {...shellProps}>
        <StateView
          state={errSummary.status === null ? "offline" : "error"}
          description={errSummary.detail}
          correlationId={errSummary.correlationId ?? undefined}
          primaryAction={{ label: "Retry", onClick: () => void meQuery.refetch() }}
        />
      </AppShell>
    );
  }

  if (!me.is_instance_owner) {
    return (
      <AppShell {...shellProps}>
        <StateView state="forbidden" />
      </AppShell>
    );
  }

  return (
    <AppShell {...shellProps}>
      <Suspense fallback={<StateView state="loading" skeletonVariant="detail" />}>
        {location.pathname === "/system/data-sharing"
          ? <SetupWizardPage managementOnly />
          : <SystemPage />}
      </Suspense>
    </AppShell>
  );
}

export function AdminRouteShell(): React.JSX.Element {
  const { t } = useI18n();
  const api = useRed2PrApi();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  if (meQuery.isPending) {
    return (
      <AppShell activePath={location.pathname} activeWorkspaceSlug="default" sseState={undefined}>
        <div className="red2pr-page-stack">
          <StateView state="loading" skeletonVariant="detail" />
        </div>
      </AppShell>
    );
  }

  if (meQuery.isError) {
    if (meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401) {
      return <Navigate to={buildLoginRedirectHref(location.pathname, location.search)} replace />;
    }
    const errSummary = extractAuthProblemSummary(meQuery.error, t("state.error.description"));
    return (
      <AppShell activePath={location.pathname} activeWorkspaceSlug="default" sseState={undefined}>
        <StateView
          state="error"
          description={errSummary.detail}
          correlationId={errSummary.correlationId ?? undefined}
        />
      </AppShell>
    );
  }

  const me = meQuery.data.data;
  const navOptions = toWorkspaceNavOptions(me.workspaces);
  const defaultSlug = resolvePreferredWorkspaceSlug(queryClient, navOptions);

  if (!me.is_instance_owner) {
    return (
      <AppShell
        activePath={location.pathname}
        activeWorkspaceSlug={defaultSlug}
        workspaces={navOptions}
        onSelectWorkspace={(nextSlug) => navigate(`/w/${encodeURIComponent(nextSlug)}/overview`)}
        sseState={undefined}
      >
        <StateView state="forbidden" />
      </AppShell>
    );
  }

  return <Navigate to="/system" replace />;
}

export function AppRoutes(): React.JSX.Element {
  const api = useRed2PrApi();
  const queryClient = useQueryClient();
  const location = useLocation();
  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });
  const me = meQuery.data?.data ?? null;
  const isUnauthorized = meQuery.isError && meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401;
  const shouldReadSetup = isUnauthorized || me?.is_instance_owner === true;
  const setupQuery = useQuery({
    queryKey: ["setup", "lifecycle", meQuery.isSuccess ? "authenticated" : "anonymous"],
    queryFn: () => api.getSetupState(),
    enabled: !meQuery.isPending && shouldReadSetup,
    retry: false,
  });
  const path = location.pathname;
  const isLoginFlow = path === "/login" || path === "/login/recovery" || path === "/auth/oidc/callback";
  const isSetupPath = path === "/setup" || path.startsWith("/setup/");

  if (isUnauthorized) {
    if (setupQuery.isSuccess && !setupQuery.data.data.owner_claimed) {
      if (!isSetupPath) return <Navigate to="/setup" replace />;
    } else if (setupQuery.error instanceof Red2PrApiError && setupQuery.error.status === 401) {
      if (!isLoginFlow) return <Navigate to={buildLoginRedirectHref(path, location.search)} replace />;
    }
  }

  if (me?.is_instance_owner && setupQuery.isSuccess) {
    const setup = setupQuery.data.data;
    if (setup.completed_at === null) {
      if (!isSetupPath) return <Navigate to="/setup" replace />;
    } else if (isSetupPath || path === "/login" || path === "/login/recovery") {
      const workspaceSlug = resolvePreferredWorkspaceSlug(
        queryClient,
        toWorkspaceNavOptions(me.workspaces),
        setup.default_workspace_slug,
      );
      return <Navigate to={`/w/${encodeURIComponent(workspaceSlug)}/overview`} replace />;
    }
  }

  if (me !== null && me.is_instance_owner === false && (path === "/login" || isSetupPath)) {
    const workspaceSlug = resolvePreferredWorkspaceSlug(queryClient, toWorkspaceNavOptions(me.workspaces));
    return <Navigate to={`/w/${encodeURIComponent(workspaceSlug)}/overview`} replace />;
  }

  if (path === "/" && (meQuery.isPending || (shouldReadSetup && setupQuery.isPending))) {
    return <></>;
  }

  const fallbackWorkspaceSlug = resolvePreferredWorkspaceSlug(
    queryClient,
    toWorkspaceNavOptions(me?.workspaces),
    setupQuery.data?.data.default_workspace_slug ?? null,
  );

  return (
    <Suspense fallback={<StateView state="loading" skeletonVariant="detail" />}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/login/recovery" element={<AccountRecoveryPage />} />
        <Route path="/auth/oidc/callback" element={<OidcCallbackPage />} />
        <Route path="/setup" element={<SetupWizardPage />} />
        <Route path="/setup/*" element={<SetupWizardPage />} />
        <Route path="/integrations/github/callback" element={<GitHubCallbackRedirectRoute />} />
        <Route path="/account" element={<AccountRouteShell />} />
        <Route path="/telegram/confirm" element={<TelegramIntentConfirmPage />} />
        <Route path="/mcp/approval" element={<McpIntentConfirmPage />} />
        <Route path="/system/data-sharing" element={<SystemRouteShell />} />
        <Route path="/system" element={<SystemRouteShell />} />
        <Route path="/w/:ws/*" element={<WorkspaceRouteShell />} />
        <Route path="/admin/*" element={<AdminRouteShell />} />
        <Route
          path="*"
          element={<Navigate to={`/w/${encodeURIComponent(fallbackWorkspaceSlug)}/overview`} replace />}
        />
      </Routes>
    </Suspense>
  );
}

export function App(): React.JSX.Element {
  return (
    <BrowserRouter>
      <I18nProvider>
        <ThemeProvider defaultMode="system">
          <ApiClientProvider>
            <AppErrorBoundary>
              <AppRoutes />
            </AppErrorBoundary>
          </ApiClientProvider>
        </ThemeProvider>
      </I18nProvider>
    </BrowserRouter>
  );
}
