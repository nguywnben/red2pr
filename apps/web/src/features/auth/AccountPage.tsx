import { InputControl } from "../../shared/ui";
import { Red2PrApiError, type MfaEnrollResponse, type SessionListItem } from "@red2pr/ts-client";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import React, { useCallback, useId, useMemo, useRef, useState } from "react";
import { Navigate, useNavigate } from "react-router";
import { useRed2PrApi } from "../../shared/api";
import { useI18n } from "../../shared/i18n";
import {
  AlertDialog,
  Button,
  CodeBlock,
  ConfirmActionButton,
  Skeleton,
  StateView,
  StatusGlyph,
  Table,
  sanitizeUntrustedText,
  type TableColumn,
} from "../../shared/ui";
import {
  extractAuthProblemSummary,
  isStepUpValid,
  type AuthProblemSummary,
} from "./authHelpers";
import { StepUpDialog } from "./StepUpDialog";
import { TelegramLinkCard } from "./TelegramLinkCard";

interface SessionTableRow extends Record<string, unknown> {
  readonly id: string;
  readonly is_current: boolean;
  readonly auth_strength: string;
  readonly client_ip: string | null;
  readonly user_agent_summary: string | null;
  readonly last_seen_at: string;
  readonly expires_at: string;
}

function formatSessionDevice(
  rawUserAgent: string | null,
  fallback: string,
): { readonly label: string; readonly title?: string } {
  if (!rawUserAgent) {
    return { label: fallback };
  }
  const safeUa = sanitizeUntrustedText(rawUserAgent).text.trim();
  if (!safeUa) {
    return { label: fallback };
  }
  if (!safeUa.startsWith("Mozilla/")) {
    return { label: safeUa };
  }
  const browserMatch =
    safeUa.match(/Edg\/(\d+)/) ??
    safeUa.match(/Firefox\/(\d+)/) ??
    safeUa.match(/Chrome\/(\d+)/) ??
    safeUa.match(/Version\/(\d+).*Safari/);
  const browserLabel = safeUa.includes("Edg/")
    ? `Edge ${browserMatch?.[1] ?? ""}`.trim()
    : safeUa.includes("Firefox/")
      ? `Firefox ${browserMatch?.[1] ?? ""}`.trim()
      : safeUa.includes("Chrome/")
        ? `Chrome ${browserMatch?.[1] ?? ""}`.trim()
        : safeUa.includes("Safari/")
          ? `Safari ${browserMatch?.[1] ?? ""}`.trim()
          : "Browser";
  const osLabel = safeUa.includes("Windows")
    ? "Windows"
    : safeUa.includes("Mac OS X") || safeUa.includes("Macintosh")
      ? "macOS"
      : safeUa.includes("Android")
        ? "Android"
        : safeUa.includes("iPhone") || safeUa.includes("iPad")
          ? "iOS"
          : safeUa.includes("Linux")
            ? "Linux"
            : null;
  return {
    label: osLabel ? `${browserLabel} · ${osLabel}` : browserLabel,
    title: safeUa,
  };
}

function toSessionRow(item: SessionListItem): SessionTableRow {
  return {
    id: item.id,
    is_current: item.is_current,
    auth_strength: item.auth_strength,
    client_ip: item.client_ip ?? null,
    user_agent_summary: item.user_agent_summary ?? null,
    last_seen_at: item.last_seen_at,
    expires_at: item.expires_at,
  };
}

export function AccountPage(): React.JSX.Element {
  const { t, formatDisplayTimestamp } = useI18n();
  const api = useRed2PrApi();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const mfaConfirmOtpId = useId();
  const mfaDisableCodeId = useId();

  const [stepUpDialogOpen, setStepUpDialogOpen] = useState(false);
  const pendingStepUpActionRef = useRef<(() => void) | null>(null);

  const [pendingEnrollment, setPendingEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [confirmOtp, setConfirmOtp] = useState("");
  const [onceRecoveryCodes, setOnceRecoveryCodes] = useState<readonly string[] | null>(null);
  const [disableRecoveryCode, setDisableRecoveryCode] = useState("");
  const [disableMfaConfirmOpen, setDisableMfaConfirmOpen] = useState(false);
  const [actionError, setActionError] = useState<AuthProblemSummary | null>(null);

  const meQuery = useQuery({
    queryKey: ["auth", "me"],
    queryFn: () => api.getMe(),
    retry: false,
  });

  const sessionsQuery = useQuery({
    queryKey: ["auth", "me", "sessions"],
    queryFn: () => api.listMySessions(),
    enabled: meQuery.isSuccess,
    retry: false,
  });

  const requireStepUpThen = useCallback(
    (stepUpValidUntil: string | null | undefined, action: () => void): void => {
      if (isStepUpValid(stepUpValidUntil)) {
        action();
        return;
      }
      pendingStepUpActionRef.current = action;
      setStepUpDialogOpen(true);
    },
    [],
  );

  const handleStepUpVerified = useCallback((): void => {
    void queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
    const nextAction = pendingStepUpActionRef.current;
    pendingStepUpActionRef.current = null;
    if (nextAction !== null) {
      nextAction();
    }
  }, [queryClient]);

  const logoutMutation = useMutation({
    mutationFn: () => api.logout(),
    onSuccess: () => {
      queryClient.clear();
      void navigate("/login", { replace: true });
    },
    onError: (err) => {
      setActionError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const startEnrollMutation = useMutation({
    mutationFn: () => api.enrollMyMfa({}),
    onSuccess: (envelope) => {
      setActionError(null);
      setConfirmOtp("");
      setPendingEnrollment(envelope.data);
    },
    onError: (err) => {
      if (err instanceof Red2PrApiError && err.problem.code === "step_up_required") {
        pendingStepUpActionRef.current = () => {
          startEnrollMutation.mutate();
        };
        setStepUpDialogOpen(true);
        return;
      }
      setActionError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const confirmEnrollMutation = useMutation({
    mutationFn: async () => {
      if (!pendingEnrollment?.challenge_id) {
        throw new Error("Missing active MFA enrollment challenge.");
      }
      return api.enrollMyMfa({
        challenge_id: pendingEnrollment.challenge_id,
        otp: confirmOtp.trim(),
      });
    },
    onSuccess: async (envelope) => {
      setActionError(null);
      setPendingEnrollment(null);
      setConfirmOtp("");
      setOnceRecoveryCodes(envelope.data.recovery_codes ?? []);
      await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
    },
    onError: (err) => {
      if (err instanceof Red2PrApiError && err.problem.code === "step_up_required") {
        pendingStepUpActionRef.current = () => {
          confirmEnrollMutation.mutate();
        };
        setStepUpDialogOpen(true);
        return;
      }
      setActionError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const disableMfaMutation = useMutation({
    mutationFn: () =>
      api.deleteMyMfa({
        recovery_authorization: disableRecoveryCode.trim(),
      }),
    onSuccess: async () => {
      setActionError(null);
      setDisableRecoveryCode("");
      await queryClient.invalidateQueries({ queryKey: ["auth", "me"] });
    },
    onError: (err) => {
      if (err instanceof Red2PrApiError && err.problem.code === "step_up_required") {
        pendingStepUpActionRef.current = () => {
          disableMfaMutation.mutate();
        };
        setStepUpDialogOpen(true);
        return;
      }
      setActionError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const revokeSessionMutation = useMutation({
    mutationFn: async (row: SessionTableRow) => {
      await api.revokeMySession(row.id);
      return row;
    },
    onSuccess: async (revokedRow) => {
      setActionError(null);
      if (revokedRow.is_current) {
        queryClient.clear();
        void navigate("/login", { replace: true });
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["auth", "me", "sessions"] });
    },
    onError: (err) => {
      setActionError(extractAuthProblemSummary(err, t("state.error.description")));
    },
  });

  const sessionRows = useMemo<SessionTableRow[]>(
    () => (sessionsQuery.data?.data.items ?? []).map(toSessionRow),
    [sessionsQuery.data],
  );

  const sessionColumns = useMemo<TableColumn<SessionTableRow>[]>(
    () => [
      {
        key: "user_agent_summary",
        header: t("account.colSessionDevice"),
        renderCell: (row) => {
          const device = formatSessionDevice(row.user_agent_summary, t("account.unknownDevice"));
          return (
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
              <span title={device.title}>{device.label}</span>
              {row.is_current ? (
                <span className="red2pr-badge-pill red2pr-tone-success">
                  <StatusGlyph kind="check" />
                  <span>{t("account.currentSessionBadge")}</span>
                </span>
              ) : null}
            </div>
          );
        },
      },
      {
        key: "auth_strength",
        header: t("account.colSessionStrength"),
        renderCell: (row) => (
          <span
            className={`red2pr-badge-pill ${
              row.auth_strength === "mfa" ? "red2pr-tone-success" : "red2pr-tone-neutral"
            }`}
          >
            {row.auth_strength.toUpperCase()}
          </span>
        ),
      },
      {
        key: "client_ip",
        header: t("account.colSessionIp"),
        renderCell: (row) => (
          <code>{row.client_ip ? sanitizeUntrustedText(row.client_ip).text : "—"}</code>
        ),
      },
      {
        key: "last_seen_at",
        header: t("account.colSessionLastSeen"),
        renderCell: (row) => <span>{formatDisplayTimestamp(row.last_seen_at).localText}</span>,
      },
      {
        key: "expires_at",
        header: t("account.colSessionExpires"),
        renderCell: (row) => <span>{formatDisplayTimestamp(row.expires_at).localText}</span>,
      },
      {
        key: "id",
        header: t("account.colSessionAction"),
        renderCell: (row) =>
          row.is_current ? (
            <ConfirmActionButton
              label={t("account.revokeSessionAction")}
              variant="secondary"
              size="sm"
              isDisabled={revokeSessionMutation.isPending}
              confirmationTitle="Revoke this session?"
              confirmationDescription="This will end your current session and return you to sign in."
              confirmationActionLabel="Revoke session"
              onConfirm={async () => {
                await revokeSessionMutation.mutateAsync(row);
              }}
            />
          ) : (
            <Button
              label={t("account.revokeSessionAction")}
              variant="destructive"
              size="sm"
              isDisabled={revokeSessionMutation.isPending}
              onClick={() => revokeSessionMutation.mutate(row)}
            />
          ),
      },
    ],
    [formatDisplayTimestamp, revokeSessionMutation, t],
  );

  if (meQuery.isError) {
    if (meQuery.error instanceof Red2PrApiError && meQuery.error.status === 401) {
      return <Navigate to="/login" replace />;
    }
    const errSummary = extractAuthProblemSummary(meQuery.error, t("state.error.description"));
    return (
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
    );
  }

  const me = meQuery.data?.data ?? null;
  const stepUpActive = isStepUpValid(me?.step_up_valid_until ?? null);

  return (
    <div className="red2pr-page-stack">
      <div className="red2pr-card-header">
        <div>
          <h1 >{t("account.pageTitle")}</h1>
          <p className="red2pr-field-hint">{t("account.pageSubtitle")}</p>
        </div>
        <div className="red2pr-button-row">
          <Button
            label={t("account.verifyStepUpAction")}
            variant="secondary"
            onClick={() => {
              pendingStepUpActionRef.current = null;
              setStepUpDialogOpen(true);
            }}
          />
          <Button
            label={t("account.signOut")}
            variant="secondary"
            isLoading={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
          />
        </div>
      </div>

      {actionError !== null ? (
        <div
          role="alert"
          data-testid="account-error-banner"
          className={`red2pr-inline-alert ${
            actionError.status === 429 ? "red2pr-tone-warning" : "red2pr-tone-danger"
          }`}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
            <StatusGlyph kind={actionError.status === 429 ? "clock" : "error"} />
            <span>
              {actionError.status === 429 && actionError.retryAfterSeconds !== null
                ? t("auth.rateLimitedNotice", { seconds: actionError.retryAfterSeconds })
                : actionError.detail}
            </span>
          </div>
          {actionError.correlationId ? (
            <div>
              <code>{t("state.correlationId", { correlationId: actionError.correlationId })}</code>
            </div>
          ) : null}
        </div>
      ) : null}

      <section
        className="red2pr-surface red2pr-card-section"
        aria-labelledby="account-profile-heading"
      >
        <div className="red2pr-card-header">
          <h2 id="account-profile-heading">
            {t("account.profileTitle")}
          </h2>
        </div>

        <dl className="red2pr-kv-grid red2pr-account-summary-grid">
          <div className="red2pr-kv-item">
            <dt className="red2pr-kv-term">{t("account.fieldDisplayName")}</dt>
            <dd className="red2pr-kv-detail">
              {me ? sanitizeUntrustedText(me.user.display_name).text : <Skeleton width={132} height={16} radius={1} index={0} />}
            </dd>
          </div>
          <div className="red2pr-kv-item">
            <dt className="red2pr-kv-term">{t("account.fieldEmail")}</dt>
            <dd className="red2pr-kv-detail">
              {me
                ? me.user.email
                  ? sanitizeUntrustedText(me.user.email).text
                  : t("account.fieldEmailUnset")
                : <Skeleton width={160} height={16} radius={1} index={1} />}
            </dd>
          </div>
          <div className="red2pr-kv-item">
            <dt className="red2pr-kv-term">{t("account.fieldStatus")}</dt>
            <dd className="red2pr-kv-detail">
              {me ? me.user.status : <Skeleton width={80} height={16} radius={1} index={2} />}
            </dd>
          </div>
          <div className="red2pr-kv-item">
            <dt className="red2pr-kv-term">{t("account.fieldAuthStrength")}</dt>
            <dd className="red2pr-kv-detail">
              {me ? me.session.auth_strength.toUpperCase() : <Skeleton width={96} height={16} radius={1} index={3} />}
            </dd>
          </div>
          <div className="red2pr-kv-item">
            <dt className="red2pr-kv-term">{t("account.fieldStepUp")}</dt>
            <dd className="red2pr-kv-detail">
              {me
                ? stepUpActive && me.step_up_valid_until
                  ? t("account.stepUpActive", { until: formatDisplayTimestamp(me.step_up_valid_until).localText })
                  : t("account.stepUpInactive")
                : <Skeleton width={140} height={16} radius={1} index={4} />}
            </dd>
          </div>
        </dl>

        <div>
          <h3 >
            {t("account.grantsHeading")}
          </h3>
          {me === null ? (
            <Skeleton width="60%" height={16} radius={1} index={5} />
          ) : (me.memberships ?? []).length === 0 ? (
            <p className="red2pr-field-hint">{t("account.grantsEmpty")}</p>
          ) : (
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {(me.memberships ?? []).map((membership) => {
                const matchedWs = (me.workspaces ?? []).find((ws) => ws.id === membership.workspace_id);
                return (
                  <li key={membership.id}>
                    {matchedWs ? (
                      <>
                        <strong>{sanitizeUntrustedText(matchedWs.name).text}</strong>{" "}
                        (<code>{matchedWs.slug}</code>)
                      </>
                    ) : (
                      <code>{membership.workspace_id}</code>
                    )}{" "}
                    — <span className="red2pr-badge-pill red2pr-tone-neutral">{membership.role}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>

      <section
        className="red2pr-surface red2pr-card-section"
        aria-labelledby="account-mfa-heading"
      >
        <div className="red2pr-card-header">
          <h2 id="account-mfa-heading" >
            {t("account.mfaTitle")}
          </h2>
        </div>

        {me?.mfa_required_for_privileged ? (
          <div className="red2pr-inline-alert red2pr-tone-info">
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <StatusGlyph kind="lock" />
              <span>{t("account.mfaMandatoryNotice")}</span>
            </div>
          </div>
        ) : null}

        {onceRecoveryCodes !== null ? (
          <div
            data-testid="mfa-recovery-codes-panel"
            className="red2pr-inline-alert red2pr-tone-warning"
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
              <StatusGlyph kind="warn" />
              <span>{t("account.mfaRecoveryOnceWarning")}</span>
            </div>
            <ul className="red2pr-code-grid" style={{ marginTop: 8 }}>
              {onceRecoveryCodes.map((code) => (
                <li key={code} className="red2pr-code-chip">
                  {code}
                </li>
              ))}
            </ul>
            <div className="red2pr-button-row" style={{ marginTop: 10 }}>
              <Button
                label={t("account.mfaAcknowledgeCodes")}
                variant="primary"
                onClick={() => setOnceRecoveryCodes(null)}
              />
            </div>
          </div>
        ) : null}

        {pendingEnrollment !== null ? (
          <form
            className="red2pr-form-stack"
            data-testid="mfa-enrollment-confirm-form"
            onSubmit={(event) => {
              event.preventDefault();
              setActionError(null);
              confirmEnrollMutation.mutate();
            }}
            noValidate
          >
            <div className="red2pr-inline-alert red2pr-tone-warning">
              <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600 }}>
                <StatusGlyph kind="warn" />
                <span>{t("account.mfaSecretOnceWarning")}</span>
              </div>
            </div>

            <div className="red2pr-field">
              <span className="red2pr-field-label">{t("account.mfaSecretLabel")}</span>
              <CodeBlock
                data-testid="mfa-secret-once"
                code={pendingEnrollment.secret_base32 ?? ""}
                language="plaintext"
                hasLanguageLabel={false}
                hasCopyButton
                isWrapped
                size="sm"
                width="100%"
              />
            </div>

            {pendingEnrollment.otpauth_uri ? (
              <div className="red2pr-field">
                <span className="red2pr-field-label">{t("account.mfaUriLabel")}</span>
                <CodeBlock
                  code={pendingEnrollment.otpauth_uri}
                  language="plaintext"
                  hasLanguageLabel={false}
                  hasCopyButton
                  isWrapped
                  size="sm"
                  width="100%"
                />
              </div>
            ) : null}

            <div className="red2pr-field">
              <label htmlFor={mfaConfirmOtpId} className="red2pr-field-label">
                {t("account.mfaConfirmOtpLabel")}
              </label>
              <InputControl
                id={mfaConfirmOtpId}
                className="red2pr-control-input"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                required
                value={confirmOtp}
                onChange={(event) => setConfirmOtp(event.target.value)}
              />
            </div>

            <div className="red2pr-button-row">
              <Button
                label={t("account.mfaConfirmAction")}
                variant="primary"
                type="submit"
                isLoading={confirmEnrollMutation.isPending}
                isDisabled={confirmOtp.trim().length < 6 || confirmEnrollMutation.isPending}
              />
              <Button
                label={t("account.mfaCancelSetup")}
                variant="secondary"
                isDisabled={confirmEnrollMutation.isPending}
                onClick={() => {
                  setPendingEnrollment(null);
                  setConfirmOtp("");
                }}
              />
            </div>
          </form>
        ) : (
          <div className="red2pr-button-row">
            <Button
              label={me?.mfa_enabled ? t("account.mfaRotateEnroll") : t("account.mfaStartEnroll")}
              variant="primary"
              isLoading={startEnrollMutation.isPending}
              isDisabled={me === null}
              onClick={() => {
                setActionError(null);
                requireStepUpThen(me?.step_up_valid_until ?? null, () => {
                  startEnrollMutation.mutate();
                });
              }}
            />
          </div>
        )}

        {me?.mfa_enabled && pendingEnrollment === null ? (
          <form
            className="red2pr-form-stack"
            style={{
              borderTop: "1px solid var(--red2pr-border-subtle)",
              paddingTop: 14,
            }}
            onSubmit={(event) => {
              event.preventDefault();
              setDisableMfaConfirmOpen(true);
            }}
            noValidate
          >
            <div>
              <h3 >
                {t("account.mfaDisableHeading")}
              </h3>
              <p className="red2pr-field-hint">{t("account.mfaDisableDesc")}</p>
            </div>

            <div className="red2pr-field">
              <label htmlFor={mfaDisableCodeId} className="red2pr-field-label">
                {t("account.mfaDisableCodeLabel")}
              </label>
              <InputControl
                id={mfaDisableCodeId}
                className="red2pr-control-input"
                type="text"
                autoComplete="off"
                required
                value={disableRecoveryCode}
                onChange={(event) => setDisableRecoveryCode(event.target.value)}
              />
            </div>

            <div className="red2pr-button-row">
              <Button
                label={t("account.mfaDisableAction")}
                variant="destructive"
                type="submit"
                isDisabled={
                  disableRecoveryCode.trim().length < 10 || disableMfaMutation.isPending
                }
              />
            </div>
          </form>
        ) : null}

        <AlertDialog
          isOpen={disableMfaConfirmOpen}
          onOpenChange={setDisableMfaConfirmOpen}
          title="Disable authenticator MFA?"
          description="This reduces account protection. A recovery code and any required step-up verification are still required."
          actionLabel="Disable MFA"
          isActionLoading={disableMfaMutation.isPending}
          onAction={async () => {
            setActionError(null);
            if (!isStepUpValid(me?.step_up_valid_until ?? null)) {
              setDisableMfaConfirmOpen(false);
              pendingStepUpActionRef.current = () => disableMfaMutation.mutate();
              setStepUpDialogOpen(true);
              return;
            }
            try {
              await disableMfaMutation.mutateAsync();
            } catch {
              // The mutation handler renders the canonical error and correlation ID.
            }
            setDisableMfaConfirmOpen(false);
          }}
        />
      </section>

      <TelegramLinkCard
        link={me?.telegram_link ?? { status: "not_configured" }}
        requireStepUpThen={(action) => requireStepUpThen(me?.step_up_valid_until ?? null, action)}
      />

      <section
        className="red2pr-surface red2pr-card-section"
        aria-labelledby="account-sessions-heading"
      >
        <div>
          <h2 id="account-sessions-heading" >
            {t("account.sessionsTitle")}
          </h2>
          <p className="red2pr-field-hint">{t("account.sessionsSubtitle")}</p>
        </div>

        <Table<SessionTableRow>
          aria-label={t("account.sessionsTableLabel")}
          data={sessionRows}
          columns={sessionColumns}
          idKey="id"
          density="compact"
        />
      </section>

      <StepUpDialog
        isOpen={stepUpDialogOpen}
        mfaEnabled={me?.mfa_enabled ?? false}
        onOpenChange={(nextOpen) => {
          setStepUpDialogOpen(nextOpen);
          if (!nextOpen) {
            pendingStepUpActionRef.current = null;
          }
        }}
        onVerified={handleStepUpVerified}
      />
    </div>
  );
}
