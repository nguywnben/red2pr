"""Durable retention queue worker; database state commits before object-store deletion."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, delete, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.primitives import new_uuid7
from red2pr_control.analytics_audit.audit_chain import append_audit_entry
from red2pr_control.db.base import (
    ArtifactBlobModel,
    ArtifactDeletionJobModel,
    ArtifactModel,
    Base,
    EffectReplayGuardModel,
    EffectTombstoneModel,
    OidcAuthTransactionModel,
    ReportExportModel,
    SessionModel,
    SupportBundleModel,
    WebhookInboxModel,
    WorkspaceModel,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.operations.backup_restore import BACKUP_HOLD_LOCK
from red2pr_control.triage_evidence.artifact_store import (
    ArtifactStoreProtocol,
    purge_expired_artifacts_in_tx,
)

logger = logging.getLogger(__name__)

# Webhook inbox rows in these states are still in flight; retention must not
# delete them even after retention_until passes (NFR-07).
_WEBHOOK_IN_FLIGHT_STATUSES = ("received", "reconcile_pending")

# Cap on row ids embedded in sweep audit metadata (counts always recorded).
_AUDIT_ID_CAP = 50


class RetentionPurgeWorker:
    """Claim one tenant job at a time and safely retry idempotent object deletion."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        store: ArtifactStoreProtocol | None,
        poll_interval: float = 15,
        staged_orphan_ttl: timedelta = timedelta(hours=24),
    ) -> None:
        self.session_factory = session_factory
        self.store = store
        self.poll_interval = poll_interval
        self.staged_orphan_ttl = staged_orphan_ttl

    async def process_one(self, *, workspace_id: str, now: datetime | None = None) -> bool:
        """Hold the shared backup/deletion fence through physical object deletion."""
        async with self.session_factory() as hold_db:
            await hold_db.execute(
                text("SELECT pg_advisory_lock(:lock_id)"), {"lock_id": BACKUP_HOLD_LOCK}
            )
            try:
                return await self._process_one_under_backup_hold(workspace_id=workspace_id, now=now)
            finally:
                await hold_db.execute(
                    text("SELECT pg_advisory_unlock(:lock_id)"), {"lock_id": BACKUP_HOLD_LOCK}
                )
                await hold_db.commit()

    async def _process_one_under_backup_hold(
        self, *, workspace_id: str, now: datetime | None = None
    ) -> bool:
        """Delete one claimed blob, holding row locks across the physical delete.

        The job, blob and referencing artifact rows stay locked
        (``FOR UPDATE``) from claim through ``store.delete_blob`` and the
        completion write, so a legal hold placed mid-delete (the urgent
        incident-response case) blocks until the outcome is committed
        instead of racing the unlocked read. Either the blob hold or any
        referencing artifact hold blocks deletion.
        """
        ref_now = now.astimezone(UTC) if now else datetime.now(tz=UTC)
        if self.store is None:
            return False
        async with workspace_rls_session(self.session_factory, workspace_id=workspace_id) as db:
            job = await db.scalar(
                select(ArtifactDeletionJobModel)
                .where(
                    or_(
                        ArtifactDeletionJobModel.state == "pending",
                        ArtifactDeletionJobModel.state == "claimed",
                    ),
                    ArtifactDeletionJobModel.available_at <= ref_now,
                )
                .order_by(
                    ArtifactDeletionJobModel.available_at, ArtifactDeletionJobModel.created_at
                )
                .with_for_update(skip_locked=True)
                .limit(1)
            )
            if job is None:
                return False
            blob = await db.scalar(
                select(ArtifactBlobModel)
                .where(
                    ArtifactBlobModel.workspace_id == workspace_id,
                    ArtifactBlobModel.id == job.blob_id,
                )
                .with_for_update()
            )
            if blob is None or blob.blob_state == "purged":
                job.state = "deleted"
                job.completed_at = ref_now
                job.error_code = None
                return True
            if blob.blob_state != "finalized":
                job.state = "failed"
                job.error_code = "blob_state_invalid"
                return True
            artifact_rows = list(
                (
                    await db.scalars(
                        select(ArtifactModel)
                        .where(
                            ArtifactModel.workspace_id == workspace_id,
                            ArtifactModel.blob_id == blob.id,
                        )
                        .with_for_update()
                    )
                ).all()
            )
            artifact_held = any(row.legal_hold for row in artifact_rows)
            if blob.legal_hold or artifact_held:
                # Hold placed after enqueue (or never cleared): never touch
                # the physical object. Reschedule so clearing the hold lets
                # the existing durable job complete without new enqueue.
                # Audit only the transition into the blocked state so
                # repeated blocked cycles cannot spam the audit chain.
                transition = job.error_code != "legal_hold"
                job.state = "pending"
                job.error_code = "legal_hold"
                job.available_at = ref_now + timedelta(minutes=15)
                if transition:
                    await append_audit_entry(
                        db,
                        actor_type="system",
                        actor_id="retention-worker",
                        action="artifact.retention.legal_hold_blocked",
                        target=f"artifact_blob:{blob.id}",
                        decision="deny",
                        reason_code="legal_hold",
                        correlation_id=job.correlation_id,
                        workspace_id=workspace_id,
                        occurred_at=ref_now,
                        metadata={
                            "attempt": job.attempts,
                            "blob_legal_hold": blob.legal_hold,
                            "artifact_legal_hold": artifact_held,
                        },
                    )
                return True
            storage_ref = blob.storage_ref
            blob_id = blob.id
            job.state = "claimed"
            job.attempts += 1
            attempt = job.attempts
            correlation_id = job.correlation_id
            job.available_at = ref_now + timedelta(minutes=5)

            try:
                await self.store.delete_blob(workspace_id=workspace_id, storage_ref=storage_ref)
            except Exception:
                job.state = "pending"
                job.error_code = "storage_delete_failed"
                job.available_at = ref_now + timedelta(seconds=min(3600, 2 ** min(attempt, 10)))
                await append_audit_entry(
                    db,
                    actor_type="system",
                    actor_id="retention-worker",
                    action="artifact.retention.delete_retry",
                    target=f"artifact_blob:{blob_id}",
                    decision="error",
                    reason_code="storage_delete_failed",
                    correlation_id=correlation_id,
                    workspace_id=workspace_id,
                    occurred_at=ref_now,
                    metadata={"attempt": attempt},
                )
                return True

            # Completion re-check under the still-held locks: a hold cannot
            # have committed mid-delete (its UPDATE blocks on these locks),
            # but re-read the authoritative flags before transitioning.
            if blob.legal_hold or any(row.legal_hold for row in artifact_rows):
                job.state = "pending"
                job.error_code = "legal_hold"
                job.available_at = ref_now + timedelta(minutes=15)
                await append_audit_entry(
                    db,
                    actor_type="system",
                    actor_id="retention-worker",
                    action="artifact.retention.legal_hold_blocked",
                    target=f"artifact_blob:{blob_id}",
                    decision="deny",
                    reason_code="legal_hold",
                    correlation_id=correlation_id,
                    workspace_id=workspace_id,
                    occurred_at=ref_now,
                    metadata={"attempt": attempt, "phase": "completion_recheck"},
                )
                return True
            blob.blob_state = "purged"
            blob.version += 1
            blob.updated_at = ref_now
            job.state = "deleted"
            job.completed_at = ref_now
            job.error_code = None
            await append_audit_entry(
                db,
                actor_type="system",
                actor_id="retention-worker",
                action="artifact.retention.blob_deleted",
                target=f"artifact_blob:{blob_id}",
                decision="allow",
                reason_code="retention_expired",
                correlation_id=correlation_id,
                workspace_id=workspace_id,
                occurred_at=ref_now,
                metadata={"attempt": attempt},
            )
            return True

    async def purge_expired_tombstones(
        self, *, workspace_id: str, now: datetime | None = None, batch_size: int = 500
    ) -> int:
        """Delete only replay tombstones past their configured anti-replay horizon."""
        if not 1 <= batch_size <= 5000:
            raise ValueError("Retention batch size must be between 1 and 5000.")
        ref_now = now.astimezone(UTC) if now else datetime.now(tz=UTC)
        async with workspace_rls_session(self.session_factory, workspace_id=workspace_id) as db:
            expired_rows = list(
                (
                    await db.execute(
                        select(
                            EffectTombstoneModel.id,
                            EffectTombstoneModel.operation,
                            EffectTombstoneModel.logical_effect_key,
                        )
                        .where(EffectTombstoneModel.retained_until <= ref_now)
                        .order_by(EffectTombstoneModel.retained_until, EffectTombstoneModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            if not expired_rows:
                return 0
            for row in expired_rows:
                digest = hashlib.sha256(
                    row.logical_effect_key.encode("utf-8", errors="strict")
                ).hexdigest()
                await db.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                    {"key": f"effect-replay:{workspace_id}:{row.operation}:{digest}"},
                )
            await db.execute(
                pg_insert(EffectReplayGuardModel)
                .values(
                    [
                        {
                            "id": new_uuid7(now=ref_now),
                            "workspace_id": workspace_id,
                            "operation": row.operation,
                            "logical_effect_key_digest": hashlib.sha256(
                                row.logical_effect_key.encode("utf-8", errors="strict")
                            ).hexdigest(),
                            "created_at": ref_now,
                        }
                        for row in expired_rows
                    ]
                )
                .on_conflict_do_nothing(constraint="uq_effect_replay_guard_digest")
            )
            result = await db.execute(
                delete(EffectTombstoneModel)
                .where(EffectTombstoneModel.id.in_([row.id for row in expired_rows]))
                .returning(EffectTombstoneModel.id)
            )
            deleted_count = len(result.scalars().all())
            if deleted_count:
                await append_audit_entry(
                    db,
                    actor_type="system",
                    actor_id="retention-worker",
                    action="effect_tombstone.retention.purged",
                    target=f"workspace:{workspace_id}",
                    decision="allow",
                    reason_code="detail_expired_hash_guard_retained",
                    correlation_id=f"retention:tombstone:{workspace_id}:{ref_now.date().isoformat()}",
                    workspace_id=workspace_id,
                    occurred_at=ref_now,
                    metadata={"purged_details": deleted_count, "guard": "sha256"},
                )
            return deleted_count

    async def _delete_rows_by_ids(
        self,
        db: AsyncSession,
        model: type[Base],
        conditions: Sequence[ColumnElement[Any]],
        ids: list[str],
    ) -> list[str]:
        """Delete locked rows by id, repeating the full predicate (defense in depth)."""
        if not ids:
            return []
        id_column = model.__table__.c.id
        result = await db.execute(
            delete(model).where(id_column.in_(ids), *conditions).returning(id_column)
        )
        return list(result.scalars().all())

    async def _delete_export_bytes(self, rows: list[ReportExportModel]) -> list[str]:
        """Delete export objects first; return row ids cleared for deletion.

        Bytes-before-row ordering is crash-recoverable: a crash before the
        row transaction commits leaves the row for the next cycle, where
        ``delete_blob`` on the already-deleted object is a no-op. Without a
        configured store nothing is cleared — deleting the row alone would
        orphan the encrypted bytes forever (review F2).
        """
        if self.store is None:
            if rows:
                logger.warning("retention export sweep skipped: artifact store not configured")
            return []
        deletable: list[str] = []
        for row in rows:
            try:
                await self.store.delete_blob(
                    workspace_id=row.workspace_id, storage_ref=row.storage_ref
                )
            except Exception:
                logger.exception(
                    "retention export byte deletion failed; row retained for retry",
                    extra={"report_export_id": row.id},
                )
                continue
            deletable.append(row.id)
        return deletable

    async def _delete_support_bundle_bytes(self, rows: list[SupportBundleModel]) -> list[str]:
        """Delete support-bundle objects first; see ``_delete_export_bytes``."""
        if self.store is None:
            if rows:
                logger.warning("retention bundle sweep skipped: artifact store not configured")
            return []
        from red2pr_control.operations.router import _storage_ref

        deletable: list[str] = []
        for row in rows:
            try:
                await self.store.delete_blob(
                    workspace_id="instance-system",
                    storage_ref=_storage_ref(self.store, row.bundle_key),
                )
            except Exception:
                logger.exception(
                    "retention support-bundle byte deletion failed; row retained for retry",
                    extra={"support_bundle_id": row.id},
                )
                continue
            deletable.append(row.id)
        return deletable

    async def purge_expired_workspace_rows(
        self, *, workspace_id: str, now: datetime | None = None, batch_size: int = 500
    ) -> dict[str, int]:
        """Hard-delete expired report exports and settled webhook inbox rows.

        Report-export bytes are deleted from the artifact store before the
        row (and skipped entirely without a store). Rows with ``legal_hold``
        set (migration 0027) and webhook rows still in flight are always
        retained (NFR-07).
        """
        if not 1 <= batch_size <= 5000:
            raise ValueError("Retention batch size must be between 1 and 5000.")
        ref_now = now.astimezone(UTC) if now else datetime.now(tz=UTC)
        export_conditions: list[ColumnElement[Any]] = [
            ReportExportModel.workspace_id == workspace_id,
            ReportExportModel.expires_at <= ref_now,
            ReportExportModel.legal_hold.is_(False),
        ]
        inbox_conditions: list[ColumnElement[Any]] = [
            WebhookInboxModel.workspace_id == workspace_id,
            WebhookInboxModel.retention_until <= ref_now,
            WebhookInboxModel.legal_hold.is_(False),
            WebhookInboxModel.status.notin_(_WEBHOOK_IN_FLIGHT_STATUSES),
        ]
        async with workspace_rls_session(self.session_factory, workspace_id=workspace_id) as db:
            export_rows = list(
                (
                    await db.scalars(
                        select(ReportExportModel)
                        .where(*export_conditions)
                        .order_by(ReportExportModel.expires_at, ReportExportModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            export_ids = await self._delete_rows_by_ids(
                db,
                ReportExportModel,
                export_conditions,
                await self._delete_export_bytes(export_rows),
            )
            inbox_ids = list(
                (
                    await db.scalars(
                        select(WebhookInboxModel.id)
                        .where(*inbox_conditions)
                        .order_by(WebhookInboxModel.retention_until, WebhookInboxModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            deleted_inbox = await self._delete_rows_by_ids(
                db, WebhookInboxModel, inbox_conditions, inbox_ids
            )
            if export_ids or deleted_inbox:
                await append_audit_entry(
                    db,
                    actor_type="system",
                    actor_id="retention-worker",
                    action="retention.expired_rows_purged",
                    target=f"workspace:{workspace_id}",
                    decision="allow",
                    reason_code="retention_expired",
                    correlation_id=(
                        f"retention:workspace-rows:{workspace_id}:{ref_now.date().isoformat()}"
                    ),
                    workspace_id=workspace_id,
                    occurred_at=ref_now,
                    metadata={
                        "report_exports": len(export_ids),
                        "webhook_inbox": len(deleted_inbox),
                        "report_exports_ids": export_ids[:_AUDIT_ID_CAP],
                        "webhook_inbox_ids": deleted_inbox[:_AUDIT_ID_CAP],
                    },
                )
            return {"report_exports": len(export_ids), "webhook_inbox": len(deleted_inbox)}

    async def purge_expired_instance_rows(
        self, *, now: datetime | None = None, batch_size: int = 500
    ) -> dict[str, int]:
        """Hard-delete expired sessions, OIDC transactions and support bundles.

        Instance-scoped tables run under ``instance_admin`` RLS; rows with
        ``legal_hold`` set are always retained (NFR-07, migration 0027).
        Support-bundle bytes are deleted from the artifact store before the
        row (and skipped entirely without a store).
        """
        if not 1 <= batch_size <= 5000:
            raise ValueError("Retention batch size must be between 1 and 5000.")
        ref_now = now.astimezone(UTC) if now else datetime.now(tz=UTC)
        session_conditions: list[ColumnElement[Any]] = [
            SessionModel.expires_at <= ref_now,
            SessionModel.legal_hold.is_(False),
        ]
        oidc_conditions: list[ColumnElement[Any]] = [
            OidcAuthTransactionModel.expires_at <= ref_now,
            OidcAuthTransactionModel.legal_hold.is_(False),
        ]
        bundle_conditions: list[ColumnElement[Any]] = [
            SupportBundleModel.expires_at <= ref_now,
            SupportBundleModel.legal_hold.is_(False),
        ]
        async with instance_rls_session(self.session_factory, mode="instance_admin") as db:
            session_ids = list(
                (
                    await db.scalars(
                        select(SessionModel.id)
                        .where(*session_conditions)
                        .order_by(SessionModel.expires_at, SessionModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            deleted_sessions = await self._delete_rows_by_ids(
                db, SessionModel, session_conditions, session_ids
            )
            oidc_ids = list(
                (
                    await db.scalars(
                        select(OidcAuthTransactionModel.id)
                        .where(*oidc_conditions)
                        .order_by(OidcAuthTransactionModel.expires_at, OidcAuthTransactionModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            deleted_oidc = await self._delete_rows_by_ids(
                db, OidcAuthTransactionModel, oidc_conditions, oidc_ids
            )
            bundle_rows = list(
                (
                    await db.scalars(
                        select(SupportBundleModel)
                        .where(*bundle_conditions)
                        .order_by(SupportBundleModel.expires_at, SupportBundleModel.id)
                        .limit(batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            )
            deleted_bundles = await self._delete_rows_by_ids(
                db,
                SupportBundleModel,
                bundle_conditions,
                await self._delete_support_bundle_bytes(bundle_rows),
            )
            if deleted_sessions or deleted_oidc or deleted_bundles:
                await append_audit_entry(
                    db,
                    actor_type="system",
                    actor_id="retention-worker",
                    action="retention.expired_instance_rows_purged",
                    target="instance:retention",
                    decision="allow",
                    reason_code="retention_expired",
                    correlation_id=f"retention:instance-rows:{ref_now.date().isoformat()}",
                    workspace_id=None,
                    occurred_at=ref_now,
                    metadata={
                        "sessions": len(deleted_sessions),
                        "oidc_auth_transactions": len(deleted_oidc),
                        "support_bundles": len(deleted_bundles),
                        "sessions_ids": deleted_sessions[:_AUDIT_ID_CAP],
                        "oidc_auth_transactions_ids": deleted_oidc[:_AUDIT_ID_CAP],
                        "support_bundles_ids": deleted_bundles[:_AUDIT_ID_CAP],
                    },
                )
            return {
                "sessions": len(deleted_sessions),
                "oidc_auth_transactions": len(deleted_oidc),
                "support_bundles": len(deleted_bundles),
            }

    async def run_forever(self) -> None:
        """Poll each workspace, preserving tenant RLS for every data mutation.

        Crash-resilient (NFR-07): a failure in one workspace, one sweep or
        the orphan-staged pass is logged and skipped; the loop itself only
        exits on cancellation. ``CancelledError`` is never swallowed.
        """
        from red2pr_control.operations.runtime import shared_operation_lease

        while True:
            worked = False
            try:
                async with shared_operation_lease(self.session_factory) as state:
                    if not state.enabled:
                        async with instance_rls_session(
                            self.session_factory, mode="instance_admin"
                        ) as db:
                            workspace_ids = list(await db.scalars(select(WorkspaceModel.id)))
                        for workspace_id in workspace_ids:
                            try:
                                cycle_now = datetime.now(tz=UTC)
                                async with workspace_rls_session(
                                    self.session_factory, workspace_id=workspace_id
                                ) as db:
                                    if self.store is not None:
                                        await purge_expired_artifacts_in_tx(
                                            db,
                                            store=self.store,
                                            workspace_id=workspace_id,
                                            now=cycle_now,
                                        )
                                await self.purge_expired_tombstones(
                                    workspace_id=workspace_id, now=cycle_now
                                )
                                workspace_counts = await self.purge_expired_workspace_rows(
                                    workspace_id=workspace_id, now=cycle_now
                                )
                                # Never short-circuit: physical deletion must
                                # run every cycle even when sweeps deleted rows.
                                processed = await self.process_one(
                                    workspace_id=workspace_id, now=cycle_now
                                )
                                worked = any(workspace_counts.values()) or processed or worked
                            except Exception:
                                logger.exception(
                                    "retention workspace cycle failed; continuing",
                                    extra={"workspace_id": workspace_id},
                                )
                        try:
                            instance_counts = await self.purge_expired_instance_rows()
                            worked = any(instance_counts.values()) or worked
                        except Exception:
                            logger.exception("retention instance sweep failed; continuing")
                        if self.store is not None:
                            try:
                                swept = await self.store.sweep_orphan_staged(
                                    older_than=datetime.now(tz=UTC) - self.staged_orphan_ttl
                                )
                                worked = swept > 0 or worked
                            except Exception:
                                logger.exception("retention orphan sweep failed; continuing")
            except Exception:
                logger.exception("retention cycle failed; continuing")
            if not worked:
                await asyncio.sleep(self.poll_interval)
