"""Single-call run-trigger recording function (NFR-03, ADR-061).

Revision ID: 0030_record_run_trigger_function
Revises: 0029_workspace_seq_sequence

Replaces six sequential ingest round trips (semantic trigger claim,
anti-replay tombstone, sequence-allocated outbox insert, triage job insert,
staged audit insert) with one PL/pgSQL function call inside the caller's
workspace transaction. The function is SECURITY INVOKER (RLS policies apply
with the caller's GUCs, fully-qualified names only) and preserves the exact
semantics of the Python path: ``ON CONFLICT DO NOTHING`` semantic claim,
winner-only tombstone/outbox/job/audit writes, duplicate losers observe the
winning trigger/job ids. Frozen migrations 0001-0029 are untouched.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0030_record_run_trigger_function"
down_revision: str | Sequence[str] | None = "0029_workspace_seq_sequence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ROLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

_SIGNATURE_TYPES = (
    "text, text, text, text, text, text, text, text, text, text, text, text, "
    "boolean, text, text, text, text, text, boolean, text, text, text, text, "
    "timestamptz, timestamptz, text, jsonb, jsonb, jsonb, jsonb, "
    "text, text, text, text, text, jsonb"
)


def _checksum() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _resolve_app_role() -> str:
    raw_role = os.environ.get("RED2PR_APP_DB_ROLE", "red2pr_app")
    role_name = str(raw_role).strip()
    if not _ROLE_RE.fullmatch(role_name):
        raise ValueError(f"Unsafe PostgreSQL role identifier: {role_name!r}")
    return role_name


_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION public.red2pr_record_run_trigger(
    p_workspace_id text,
    p_connection_id text,
    p_repository_id text,
    p_provider text,
    p_provider_run_id text,
    p_attempt_key text,
    p_head_sha text,
    p_ref text,
    p_event_type text,
    p_status text,
    p_conclusion text,
    p_raw_vendor_status text,
    p_untrusted_fork boolean,
    p_first_source text,
    p_first_inbox_id text,
    p_candidate_trigger_id text,
    p_candidate_job_id text,
    p_correlation_id text,
    p_explicit_rerun boolean,
    p_logical_effect_key text,
    p_tombstone_id text,
    p_tombstone_origin text,
    p_request_hash text,
    p_retained_until timestamptz,
    p_now timestamptz,
    p_outbox_event_id text,
    p_outbox_payload jsonb,
    p_job_payload jsonb,
    p_audit_row_rerun jsonb,
    p_audit_row_new jsonb,
    p_inbox_id text,
    p_inbox_provider_run_id text,
    p_inbox_attempt_key text,
    p_inbox_head_sha text,
    p_inbox_repository_id text,
    p_inbox_summary jsonb
)
RETURNS TABLE (
    out_outcome text,
    out_trigger_id text,
    out_job_id text,
    out_workspace_seq bigint,
    out_is_rerun boolean,
    out_status text,
    out_disposition text,
    out_reason text
)
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $func$
DECLARE
    v_rerun boolean;
    v_inserted_id text;
    v_existing_id text;
    v_existing_job_id text;
    v_seq bigint;
    v_outcome text;
    v_trigger text;
    v_job text;
    v_status text;
    v_disposition text;
    v_reason text;
    v_audit_row jsonb;
BEGIN
    v_rerun := p_explicit_rerun OR EXISTS (
        SELECT 1 FROM public.ci_run_triggers t
        WHERE t.workspace_id = p_workspace_id
          AND t.repository_id = p_repository_id
          AND t.provider_run_id = p_provider_run_id
          AND t.attempt_key <> p_attempt_key
    );

    IF EXISTS (
        SELECT 1 FROM public.effect_tombstones e
        WHERE e.workspace_id = p_workspace_id
          AND e.operation = 'provider.ci_run.trigger'
          AND e.logical_effect_key = p_logical_effect_key
          AND e.retained_until > p_now
    ) THEN
        SELECT t.id, t.job_id INTO v_existing_id, v_existing_job_id
        FROM public.ci_run_triggers t
        WHERE t.workspace_id = p_workspace_id
          AND t.repository_id = p_repository_id
          AND t.provider_run_id = p_provider_run_id
          AND t.attempt_key = p_attempt_key;
        IF v_existing_id IS NOT NULL THEN
            v_outcome := 'duplicate';
            v_trigger := v_existing_id;
            v_job := v_existing_job_id;
            v_status := 'duplicate_semantic';
            v_disposition := 'duplicate_semantic';
            v_reason := 'semantic_run_attempt_already_triggered';
        ELSE
            v_outcome := 'tombstone_blocked';
            v_trigger := NULL;
            v_job := NULL;
            v_status := 'ignored';
            v_disposition := 'ignored_stale_replay';
            v_reason := 'tombstone_replay_blocked';
        END IF;
    ELSE
        INSERT INTO public.ci_run_triggers (
            id, workspace_id, connection_id, repository_id, provider,
            provider_run_id, attempt_key, head_sha, ref, event_type, status,
            conclusion, jobs_complete, raw_vendor_status, is_rerun,
            untrusted_fork, first_source, first_inbox_id, job_id,
            correlation_id, triggered_at, version, created_at, updated_at
        ) VALUES (
            p_candidate_trigger_id, p_workspace_id, p_connection_id,
            p_repository_id, p_provider, p_provider_run_id, p_attempt_key,
            p_head_sha, p_ref, p_event_type, p_status, p_conclusion, true,
            p_raw_vendor_status, v_rerun, p_untrusted_fork, p_first_source,
            p_first_inbox_id, p_candidate_job_id, p_correlation_id, p_now, 1,
            p_now, p_now
        )
        ON CONFLICT ON CONSTRAINT uq_ci_run_triggers_semantic DO NOTHING
        RETURNING id INTO v_inserted_id;

        IF v_inserted_id IS NULL THEN
            SELECT t.id, t.job_id INTO v_existing_id, v_existing_job_id
            FROM public.ci_run_triggers t
            WHERE t.workspace_id = p_workspace_id
              AND t.repository_id = p_repository_id
              AND t.provider_run_id = p_provider_run_id
              AND t.attempt_key = p_attempt_key;
            v_outcome := 'duplicate';
            v_trigger := v_existing_id;
            v_job := v_existing_job_id;
            v_status := 'duplicate_semantic';
            v_disposition := 'duplicate_semantic';
            v_reason := 'concurrent_semantic_duplicate_suppressed';
        ELSE
            INSERT INTO public.effect_tombstones (
                id, workspace_id, logical_effect_key, operation,
                origin_operation_id, idempotency_key, request_hash,
                resource_id, retained_until, created_at
            ) VALUES (
                p_tombstone_id, p_workspace_id,
                p_logical_effect_key, 'provider.ci_run.trigger',
                p_tombstone_origin, p_tombstone_origin, p_request_hash,
                p_tombstone_origin, p_retained_until, p_now
            )
            ON CONFLICT ON CONSTRAINT uq_effect_tombstones_logical_effect DO NOTHING;

            INSERT INTO public.outbox_events (
                id, workspace_id, workspace_seq, event_type, schema_version,
                repository_id, session_id, aggregate_id, aggregate_version,
                correlation_id, causation_id, payload, status, attempts,
                next_attempt_at, published_at, last_error_code, occurred_at,
                created_at
            ) VALUES (
                p_outbox_event_id, p_workspace_id,
                nextval('public.red2pr_workspace_seq'),
                CASE WHEN v_rerun THEN 'provider.run.retried'
                     ELSE 'provider.run.failed' END,
                1, p_repository_id, NULL, v_inserted_id, 1,
                p_correlation_id, NULL, p_outbox_payload, 'pending', 0,
                p_now, NULL, NULL, p_now, p_now
            )
            RETURNING workspace_seq INTO v_seq;

            INSERT INTO public.task_jobs (
                id, workspace_id, repository_id, repair_id, kind,
                is_repair_job, resource_id, state, priority, dedup_key,
                logical_effect_key, budget_key, correlation_id, payload_json,
                attempt, max_attempts, lease_epoch, not_before, deadline,
                recoverable, reconcile_required, version, created_at,
                updated_at
            ) VALUES (
                p_candidate_job_id, p_workspace_id, p_repository_id, NULL,
                'ci_run.triage', false, v_inserted_id, 'queued', 100,
                LEFT('ci_run.triage:' || p_repository_id || ':'
                    || p_provider_run_id || ':' || p_attempt_key, 256),
                p_logical_effect_key, 'triage:' || p_repository_id,
                p_correlation_id,
                p_job_payload || jsonb_build_object('is_rerun', v_rerun),
                1, 3, 0, p_now,
                p_now + interval '30 minutes', true, false, 1, p_now, p_now
            );

            v_audit_row := CASE WHEN v_rerun THEN p_audit_row_rerun
                                ELSE p_audit_row_new END;
            IF v_audit_row IS NOT NULL THEN
                INSERT INTO public.audit_pending (
                    id, workspace_id, repository_id, actor_type, actor_id,
                    action, target, decision, reason_code, correlation_id,
                    client_ip, metadata_json, occurred_at, content_digest,
                    version, created_at
                )
                SELECT r.id, r.workspace_id, r.repository_id, r.actor_type,
                       r.actor_id, r.action, r.target, r.decision,
                       r.reason_code, r.correlation_id, r.client_ip,
                       r.metadata_json, r.occurred_at, r.content_digest,
                       r.version, r.created_at
                FROM jsonb_to_recordset(v_audit_row) AS r(
                    id text, workspace_id text, repository_id text,
                    actor_type text, actor_id text, action text, target text,
                    decision text, reason_code text, correlation_id text,
                    client_ip text, metadata_json jsonb,
                    occurred_at timestamptz, content_digest text,
                    version integer, created_at timestamptz
                );
            END IF;

            v_outcome := 'created';
            v_trigger := v_inserted_id;
            v_job := p_candidate_job_id;
            v_status := 'normalized';
            v_disposition := 'accepted_trigger';
            v_reason := CASE WHEN v_rerun THEN 'run_attempt_retriggered'
                             ELSE 'run_failure_detected' END;
        END IF;
    END IF;

    UPDATE public.webhook_inbox SET
        status = v_status,
        disposition_reason = v_reason,
        trigger_id = v_trigger,
        processed_at = p_now,
        updated_at = p_now,
        repository_id = p_inbox_repository_id,
        provider_run_id = p_inbox_provider_run_id,
        attempt_key = p_inbox_attempt_key,
        head_sha = p_inbox_head_sha,
        normalized_summary_json = COALESCE(p_inbox_summary, normalized_summary_json)
    WHERE workspace_id = p_workspace_id AND id = p_inbox_id;

    RETURN QUERY SELECT v_outcome, v_trigger, v_job, v_seq, v_rerun,
                        v_status, v_disposition, v_reason;
    RETURN;
END;
$func$;
"""


def upgrade() -> None:
    app_role = _resolve_app_role()
    op.execute(_FUNCTION_SQL)
    op.execute(
        f"REVOKE ALL ON FUNCTION public.red2pr_record_run_trigger({_SIGNATURE_TYPES}) FROM PUBLIC;"
    )
    op.execute(
        f"GRANT EXECUTE ON FUNCTION public.red2pr_record_run_trigger({_SIGNATURE_TYPES}) "
        f'TO "{app_role}";'
    )
    op.get_bind().execute(
        sa.text(
            "INSERT INTO public.schema_migrations "
            "(revision,parent_revision,phase,checksum_sha256,"
            "compatible_min_app_version,reversible) "
            "VALUES (:revision,:parent,'expand',:checksum,'0.1.0',true)"
        ),
        {"revision": revision, "parent": down_revision, "checksum": _checksum()},
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text("DELETE FROM public.schema_migrations WHERE revision = :revision"),
        {"revision": revision},
    )
    op.execute(f"DROP FUNCTION IF EXISTS public.red2pr_record_run_trigger({_SIGNATURE_TYPES});")
