import { expect, type Page } from "@playwright/test";

/**
 * Deterministic API fixtures for the journeys-a11y suite (PAND-23).
 *
 * Honesty boundary: these fixtures intercept `/api/v1/**` at the network
 * layer so every journey renders the *real built SPA* in a *real Chromium*
 * against stable, seeded-looking payloads (shapes harvested from the
 * existing Vitest suites, which encode the OpenAPI contracts). They prove
 * rendering, navigation, theming, responsive layout, keyboard behavior,
 * and WCAG 2.2 AA conformance of the shipped bundle. They do NOT prove
 * backend behavior — that is covered by the live-stack suite
 * (e2e/live-stack.spec.ts) against the real pgserver + FastAPI stack and
 * by the Vitest/pytest suites. Requests with no fixture-table match are
 * recorded and asserted empty by each journey; id-keyed detail reads
 * under repositories/repairs/publications/task-jobs deliberately fall
 * back to the seeded detail fixture so journeys stay stable across ids.
 */
const NOW = "2026-10-29T09:00:00Z";
const EXPIRES = "2026-10-30T09:00:00Z";

export const E2E_WORKSPACE_SLUG = "acme";
export const E2E_REPO_ID = "0196f000-0000-7000-8000-000000000601";
export const E2E_REPAIR_ID = "0196f000-0000-7000-8000-000000000201";

const WS_ID = "0196f000-0000-7000-8000-000000000301";
const USER_ID = "0196f000-0000-7000-8000-000000000901";
const SESSION_ID = "0196f000-0000-7000-8000-000000000902";
const MEM_ADMIN_ID = "0196f000-0000-7000-8000-000000000401";
const MEM_BOB_ID = "0196f000-0000-7000-8000-000000000402";
const REPO_SEARCH_ID = "0196f000-0000-7000-8000-000000000602";
const GH_CONN_ID = "0196f000-0000-7000-8000-000000000501";
const RUN_ID = "0196f000-0000-7000-8000-000000000101";
const JOB_ID = "0196f000-0000-7000-8000-000000000701";
const WORKER_VM_ID = "0196f000-0000-7000-8000-000000000a01";
const WORKER_TL_ID = "0196f000-0000-7000-8000-000000000a02";
const CONSENT_ID = "0196f000-0000-7000-8000-000000000b01";
const APPROVAL_ID = "0196f000-0000-7000-8000-000000000501";
const PUBLICATION_ID = "0196f000-0000-7000-8000-000000000801";

const USER = {
  id: USER_ID,
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  display_name: "Alice Admin",
  email: "alice@example.org",
  status: "active",
};

const WORKSPACE = {
  id: WS_ID,
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  slug: "acme",
  name: "Acme",
  status: "active",
  paused: false,
  default_policy_version: 1,
};

const ME = {
  user: USER,
  session: {
    id: SESSION_ID,
    version: 1,
    created_at: NOW,
    updated_at: NOW,
    user_id: USER_ID,
    expires_at: EXPIRES,
    auth_strength: "mfa",
    step_up_at: NOW,
    grant_epoch: 1,
  },
  is_instance_owner: true,
  mfa_enabled: true,
  mfa_required_for_privileged: true,
  step_up_valid_until: "2099-01-01T00:05:00Z",
  csrf_token: "csrf.e2e.session.token.0001",
  workspaces: [WORKSPACE],
  memberships: [
    {
      id: MEM_ADMIN_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      workspace_id: WS_ID,
      user_id: USER_ID,
      role: "admin",
      repository_grants: [],
    },
  ],
  telegram_link: { status: "not_configured" },
};

const ANALYTICS = {
  workspace_id: WS_ID,
  range_start: "2026-10-01T00:00:00Z",
  range_end: "2026-10-30T23:59:59Z",
  repository_count: 2,
  funnel: [
    { key: "ingested", value: 5, numerator: null, denominator: null },
    { key: "eligible", value: 4, numerator: 4, denominator: 5 },
    { key: "executed", value: 3, numerator: 3, denominator: 4 },
    { key: "reproduced", value: 2, numerator: 2, denominator: 3 },
    { key: "locally_verified", value: 1, numerator: 1, denominator: 2 },
    { key: "publication_eligible", value: 1, numerator: 1, denominator: 1 },
    { key: "published_observed", value: 1, numerator: 1, denominator: 1 },
    { key: "remotely_verified", value: 0, numerator: 0, denominator: 1 },
  ],
  local_success_count: 1,
  remote_success_count: 0,
  unknown_count: 2,
  pending_count: 1,
  abstained_count: 1,
  costs: [
    {
      currency: "USD",
      settled: "1.250000",
      estimated_unsettled: "0.500000",
      total: "1.750000",
      unknown_rows: 1,
      usage_rows: 4,
    },
  ],
  watermark: NOW,
};

const SYSTEM_STATUS = {
  state: "ready",
  generated_at: NOW,
  application_version: "1.0.0",
  schema_revision: "0025_backup_schedule_hardening",
  database_version: "16.4",
  recovery_epoch: 1,
  maintenance_enabled: false,
  maintenance_reason: null,
  worker_protocols: [],
  checks: [{ check_id: "database", state: "ok", summary: "PostgreSQL is reachable." }],
};

const SYSTEM_DOCTOR = {
  generated_at: NOW,
  overall_state: "healthy",
  checks: [{ check_id: "database", state: "ok", summary: "Database is reachable." }],
};

function repoDto(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: E2E_REPO_ID,
    workspace_id: WS_ID,
    version: 1,
    created_at: NOW,
    updated_at: NOW,
    connection_id: GH_CONN_ID,
    provider: "github",
    external_id: "501",
    name: "acme/payments-service",
    organization: "acme",
    default_branch: "main",
    visibility: "private",
    mode: "monitor",
    paused: false,
    policy_revision: 1,
    tags: ["tier-1"],
    archived: false,
    is_fork: false,
    workflow_hazard_status: "clean",
    workflow_hazards: [],
    auto_repair_blocked: false,
    active: true,
    grant_review_required: false,
    sync_status: "ok",
    last_synced_at: NOW,
    last_ci_conclusion: "failure",
    last_ci_at: NOW,
    ...overrides,
  };
}

const REPOSITORY_CATALOG = {
  items: [
    repoDto(),
    repoDto({
      id: REPO_SEARCH_ID,
      external_id: "502",
      name: "beta-labs/search-indexer",
      organization: "beta-labs",
      mode: "approval",
      tags: ["search"],
    }),
  ],
  next_cursor: null,
  snapshot_at: NOW,
  facets: {
    tags: ["search", "tier-1"],
    organizations: ["acme", "beta-labs"],
    mode_counts: { monitor: 1, approval: 1 },
    paused_count: 0,
    hazard_flagged_count: 0,
    partial_sync_connection_ids: [GH_CONN_ID],
  },
};

const POLICY = {
  branch_allowlist: ["main", "release/*"],
  branch_denylist: ["release/frozen"],
  file_allowlist: ["src/**"],
  file_denylist: ["src/generated/**"],
  sensitive_rules: ["src/billing/**"],
  required_check_names: ["build", "unit-tests"],
  allow_test_edits: false,
  allow_config_edits: false,
  max_attempts: 3,
  max_diff_lines: 400,
  max_calls_per_session: 40,
  max_tokens_per_session: 200000,
  max_wall_seconds: 1800,
  max_cost_per_session: { amount: "2.50", currency: "USD" },
  require_baseline: true,
  inference_consent_id: null,
  runtime_profile_id: "python-3.12-isolated",
};

const EFFECTIVE_POLICY = {
  mode: "monitor",
  effective_mode: "monitor",
  paused: false,
  effective_paused: false,
  allow_sandbox_execution: false,
  allow_auto_publication: false,
  require_baseline: true,
  auto_merge: false,
  branch_allowlist: ["main", "release/*"],
  branch_denylist: ["release/frozen"],
  file_allowlist: ["src/**"],
  file_denylist: ["src/generated/**"],
  hard_denied_paths: [".env", ".git/**", "**/*.pem"],
  sensitive_rules: ["src/billing/**"],
  protected_paths: [".github/workflows/**", ".gitlab-ci.yml", "uv.lock"],
  allow_test_edits: false,
  allow_config_edits: false,
  max_attempts: 3,
  max_diff_lines: 400,
  max_calls_per_session: 40,
  max_tokens_per_session: 200000,
  max_wall_seconds: 1800,
  max_cost_per_session: { amount: "2.50", currency: "USD" },
  inference_consent_id: null,
  runtime_profile_id: "python-3.12-isolated",
  field_sources: {
    mode: "repository",
    require_baseline: "hard_invariant",
    auto_merge: "hard_invariant",
    max_attempts: "repository",
    max_diff_lines: "repository",
    paused: "repository",
    runtime_profile_id: "repository",
  },
};

const READINESS_GATES = {
  worker_isolation_ready: true,
  inference_consent_ready: true,
  workflow_hazard_blocked: false,
  grant_review_required: false,
  instance_paused: false,
  workspace_paused: false,
  blocking_reasons: [],
};

const REPOSITORY_DETAIL = {
  repository: repoDto(),
  connection_status: "ready",
  current_policy_revision: 1,
  policy: POLICY,
  effective_policy: EFFECTIVE_POLICY,
  readiness_gates: READINESS_GATES,
  sync_cursor: null,
  recent_runs: [
    {
      id: RUN_ID,
      provider: "github",
      provider_run_id: "8801",
      attempt_key: "8801:1",
      head_sha: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f68801",
      ref: "refs/heads/main",
      event_type: "push",
      status: "completed",
      conclusion: "failure",
      is_rerun: false,
      untrusted_fork: false,
      first_source: "webhook",
      job_id: JOB_ID,
      triggered_at: NOW,
    },
  ],
  active_jobs: [
    {
      job_id: JOB_ID,
      kind: "sandbox.reproduce",
      state: "leased",
      pinned_policy_revision: 1,
      impact_summary: "Leased job stays pinned to policy revision v1.",
    },
  ],
  access_grants: [
    {
      user_id: USER_ID,
      email: "alice@example.org",
      display_name: "Alice Admin",
      role: "admin",
      grant_origin: "workspace_admin",
    },
  ],
  recent_history: [
    {
      id: "0196f000-0000-7000-8000-000000000999",
      occurred_at: NOW,
      actor_id: USER_ID,
      action: "repository.policy.updated",
      decision: "allow",
      reason_code: "policy_saved",
      summary: "Initial repository policy snapshot.",
      policy_revision: 1,
    },
  ],
};

const REPOSITORY_POLICY_STATE = {
  repository_id: E2E_REPO_ID,
  workspace_id: WS_ID,
  current_revision: 1,
  mode: "monitor",
  paused: false,
  policy: POLICY,
  effective_policy: EFFECTIVE_POLICY,
  readiness_gates: READINESS_GATES,
  revisions: [
    {
      id: "0196f000-0000-7000-8000-000000000901",
      workspace_id: WS_ID,
      repository_id: E2E_REPO_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      revision: 1,
      mode: "monitor",
      paused: false,
      policy: POLICY,
      change_reason: "Snapshot v1",
      created_by_user_id: USER_ID,
    },
  ],
};

const REPAIR = {
  id: E2E_REPAIR_ID,
  workspace_id: WS_ID,
  repository_id: E2E_REPO_ID,
  run_id: RUN_ID,
  state: "policy_gate",
  proof_grade: "locally_verified",
  remote_status: "not_published",
  policy_revision: 3,
  base_sha: "b".repeat(40),
  target_ref: "refs/heads/main",
  parent_id: null,
  suspension: null,
  budget_id: "0196f000-0000-7000-8000-000000000801",
  version: 1,
  created_at: NOW,
  updated_at: NOW,
};

const DIAGNOSIS_EVIDENCE = {
  items: [
    {
      id: "diag-1",
      class: "code_regression",
      decision: "continue",
      summary: "A deterministic test failed",
      uncertainties: ["A fixture may be incomplete"],
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const PATCH_EVIDENCE = {
  items: [
    {
      id: "patch-1",
      attempt: 1,
      base_sha: "b".repeat(40),
      patch_digest: "a".repeat(64),
      changed_paths: ["src/calc.py"],
      diff_artifact_id: null,
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const VERIFICATION_EVIDENCE = {
  items: [
    {
      id: "verify-1",
      status: "verified",
      proof_grade: "locally_verified",
      patch_digest: "a".repeat(64),
      gates: [
        { id: "V-01", outcome: "passed" },
        { id: "V-02", outcome: "passed" },
        { id: "V-03", outcome: "passed" },
        { id: "V-04", outcome: "passed" },
        { id: "V-05", outcome: "passed" },
        { id: "V-06", outcome: "passed" },
        { id: "V-07", outcome: "passed" },
        { id: "V-08", outcome: "passed" },
      ],
    },
  ],
  reproductions: [
    {
      id: "repro-1",
      phase: "baseline_a",
      status: "repro_confirmed",
      base_sha: "b".repeat(40),
      patch_digest: null,
      fidelity_grade: "F1_TARGETED",
      executed_tests_count: 10,
      passed_tests_count: 9,
      failed_tests_count: 1,
      skipped_tests_count: 0,
      exit_code: 1,
      failure_reason_code: null,
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const TIMELINE_EVIDENCE = {
  items: [
    {
      id: "event-1",
      at: NOW,
      source: "audit",
      type: "repair.session.created",
      reason_code: "manual",
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const RUN_JOBS = {
  run_id: RUN_ID,
  items: [
    {
      id: JOB_ID,
      workspace_id: WS_ID,
      repository_id: E2E_REPO_ID,
      run_id: RUN_ID,
      external_id: "job-external-1",
      name: "pytest",
      status: "completed",
      conclusion: "failure",
      created_at: NOW,
      updated_at: NOW,
      version: 1,
      flaky_classification: "unknown",
      is_child_pipeline_job: false,
      log_size_bytes: 22,
      log_status: "available",
      log_truncated: false,
    },
  ],
};

const JOB_LOG = {
  job_id: JOB_ID,
  run_id: RUN_ID,
  log_status: "available",
  content: "[redacted] test output",
  start_offset: 0,
  next_offset: 22,
  returned_bytes: 22,
  total_bytes: 22,
  has_more: false,
  truncated: false,
  log_complete: true,
  redaction_version: "redaction-v1",
  incomplete_marker: null,
};

const PUBLICATION = {
  id: PUBLICATION_ID,
  version: 1,
  workspace_id: WS_ID,
  repository_id: E2E_REPO_ID,
  repair_id: E2E_REPAIR_ID,
  intent_id: "0196f000-0000-7000-8000-000000000902",
  branch: "red2pr/repair/abcd",
  expected_commit_sha: "a".repeat(40),
  provider_object_id: "pr-123",
  url: "https://github.com/acme/project/pull/123",
  status: "published",
  created_at: NOW,
  updated_at: NOW,
};

const REMOTE_CHECK = {
  id: "0196f000-0000-7000-8000-000000000903",
  version: 1,
  workspace_id: WS_ID,
  repository_id: E2E_REPO_ID,
  publication_id: PUBLICATION_ID,
  head_sha: "a".repeat(40),
  expected_check_set_digest: "b".repeat(64),
  required_check_names: ["tests", "lint", "security"],
  observations: [
    {
      check_name: "tests",
      external_id: "check-1",
      head_sha: "a".repeat(40),
      status: "completed",
      conclusion: "success",
      observed_at: NOW,
    },
    {
      check_name: "lint",
      external_id: "check-2",
      head_sha: "c".repeat(40),
      status: "completed",
      conclusion: "success",
      observed_at: NOW,
    },
  ],
  outcome: "pending",
  created_at: NOW,
  updated_at: NOW,
};

const APPROVALS = {
  items: [
    {
      approval: {
        id: APPROVAL_ID,
        workspace_id: WS_ID,
        repository_id: E2E_REPO_ID,
        repair_id: E2E_REPAIR_ID,
        intent_type: "publish_draft_pr",
        patch_digest: "a".repeat(64),
        base_sha: "b".repeat(40),
        target_ref: "refs/heads/main",
        policy_revision: 3,
        expires_at: EXPIRES,
        status: "pending",
        decision_actor: null,
        version: 1,
        created_at: NOW,
        updated_at: NOW,
      },
      requested_by: USER_ID,
      risk_level: "review",
      scope_description: "Review verified patch attempt 1",
      sensitive_change: false,
      decision: null,
      reason: null,
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const consentFixture = {
  id: CONSENT_ID,
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  purpose: "inference",
  scope: "workspace",
  workspace_id: WS_ID,
  repository_id: null,
  destination: "https://api.meta.ai/v1",
  data_classes: ["public", "workspace_internal"],
  granted_by: USER_ID,
  granted_at: NOW,
  policy_version: 1,
  status: "active",
  revoked_by: null,
  revoked_at: null,
  revoke_reason: null,
};

function pricingFixture(configured: boolean) {
  return configured
    ? {
        pricing_revision: "meta-2026-10",
        input_per_1m_tokens: { amount: "1.500000", currency: "USD" },
        output_per_1m_tokens: { amount: "6.000000", currency: "USD" },
        configured: true,
      }
    : {
        pricing_revision: "unconfigured",
        input_per_1m_tokens: { amount: "0.000000", currency: "USD" },
        output_per_1m_tokens: { amount: "0.000000", currency: "USD" },
        configured: false,
      };
}

const MODELS_STATE = {
  workspace_id: WS_ID,
  version: 1,
  updated_at: NOW,
  endpoint_base_url: "https://api.meta.ai/v1",
  endpoint_registration_id: null,
  api_key_presence: { configured: true, secret_version: 1, updated_at: NOW },
  active_inference_consent_id: CONSENT_ID,
  inference_consent_active: true,
  available_inference_consents: [consentFixture],
  suspension_reason: null,
  status_detail: null,
  retry_after_seconds: null,
  ready_for_repair_inference: true,
  models: [
    {
      model_id: "muse-spark-1.3",
      display_name: "Meta Muse Spark 1.3",
      vendor: "meta",
      tier_role: "primary",
      enabled: true,
      status: "available",
      pricing: pricingFixture(true),
      latest_snapshot: {
        id: "0196f000-0000-7000-8000-000000000c01",
        workspace_id: WS_ID,
        version: 1,
        created_at: NOW,
        updated_at: NOW,
        model_id: "muse-spark-1.3",
        tier_role: "primary",
        status: "available",
        capabilities: {
          tool_calls: "available",
          structured_output: "available",
          streaming: "available",
          context_window_tokens: 131072,
          max_output_tokens: 16384,
          rate_limit_rpm: 60,
          rate_limit_tpm: 120000,
        },
        provider_request_id: "req-meta-spark-01",
        consent_id: CONSENT_ID,
        probed_at: NOW,
        status_detail: "Capability probe succeeded.",
        suspension_reason: null,
        retry_after_seconds: null,
      },
    },
    {
      model_id: "muse-wonder-1.0",
      display_name: "Meta Muse Wonder 1.0",
      vendor: "meta",
      tier_role: "escalation",
      enabled: false,
      status: "unavailable",
      pricing: pricingFixture(true),
      latest_snapshot: null,
    },
  ],
  budget_policy: {
    max_calls_per_session: 30,
    max_tokens_per_session: 120000,
    max_patch_attempts: 2,
    max_wall_seconds: 1800,
    max_cost_per_session: { amount: "5.000000", currency: "USD" },
    daily_workspace_cap: { amount: "25.000000", currency: "USD" },
    alert_threshold_percent: 80,
  },
  escalation_policy: {
    escalation_enabled: false,
    escalation_model_id: "muse-wonder-1.0",
    escalate_after_failed_attempts: 1,
    require_probed_availability: true,
    allow_non_meta_fallback: false,
  },
  workspace_budget: {
    id: "0196f000-0000-7000-8000-000000000d01",
    workspace_id: WS_ID,
    version: 1,
    created_at: NOW,
    updated_at: NOW,
    scope_kind: "workspace_daily",
    scope_key: "daily:2026-10-29",
    currency: "USD",
    cost_cap: { amount: "25.000000", currency: "USD" },
    reserved_cost: { amount: "0.000000", currency: "USD" },
    settled_cost: { amount: "0.001200", currency: "USD" },
    unknown_cost: { amount: "0.120000", currency: "USD" },
    remaining_cost: { amount: "24.878800", currency: "USD" },
    token_cap: 0,
    reserved_tokens: 0,
    settled_tokens: 48,
    unknown_tokens: 512,
    call_cap: 0,
    reserved_calls: 0,
    settled_calls: 1,
    unknown_calls: 1,
    max_patch_attempts: 0,
    patch_attempts_used: 0,
    max_wall_seconds: 86400,
    window_started_at: "2026-10-29T00:00:00Z",
    window_ends_at: "2026-10-30T00:00:00Z",
    cancelled_at: null,
  },
  recent_usage: [],
};

const WORKER_READINESS = {
  workspace_id: WS_ID,
  ready: true,
  eligible_online_workers: 2,
  available_profiles: ["python-pytest-linux"],
  vm_isolation_available: true,
  trusted_local_warning: true,
  degraded_reason: null,
  snapshot_at: NOW,
  active_workspace_leases: [
    {
      id: "0196f000-0000-7000-8000-000000000e01",
      job_id: JOB_ID,
      repository_id: E2E_REPO_ID,
      repair_id: E2E_REPAIR_ID,
      profile_id: "python-pytest-linux",
      lease_epoch: 2,
      status: "running",
      issued_at: NOW,
      lease_expires_at: EXPIRES,
    },
  ],
};

const WORKER_FLEET = {
  items: [
    {
      id: WORKER_VM_ID,
      version: 3,
      created_at: NOW,
      updated_at: NOW,
      trust_domain: "worker-supervisor",
      profile_ids: ["python-pytest-linux"],
      capabilities: {
        network_none: true,
        seccomp: true,
        no_new_privileges: true,
        rootless: true,
        multi_tenant_hardened: true,
      },
      heartbeat_at: NOW,
      status: "online",
      host_id: "vm-node-01.internal",
      isolation_mode: "vm_isolated",
      runtime_name: "firecracker-clean",
      cpu_limit: 4,
      memory_limit_bytes: 8589934592,
      disk_limit_bytes: 21474836480,
      pids_limit: 512,
      signer_key_id: "ed25519-vm-01",
      mtls_cert_fingerprint_sha256: "a".repeat(64),
      mtls_cert_expires_at: EXPIRES,
      quarantine_reason: null,
      drain_reason: null,
      active_leases: 1,
      host_escape_warning: false,
    },
    {
      id: WORKER_TL_ID,
      version: 2,
      created_at: NOW,
      updated_at: NOW,
      trust_domain: "worker-supervisor",
      profile_ids: ["python-pytest-linux"],
      capabilities: { network_none: true, seccomp: true },
      heartbeat_at: NOW,
      status: "quarantined",
      host_id: "docker-local-01",
      isolation_mode: "oci_trusted_local",
      runtime_name: "docker",
      cpu_limit: 2,
      memory_limit_bytes: 4294967296,
      disk_limit_bytes: 10737418240,
      pids_limit: 256,
      signer_key_id: "ed25519-tl-01",
      mtls_cert_fingerprint_sha256: "b".repeat(64),
      mtls_cert_expires_at: EXPIRES,
      quarantine_reason: "conflicting_duplicate_result",
      drain_reason: null,
      active_leases: 0,
      host_escape_warning: true,
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
  summary: {
    total_count: 2,
    online_count: 1,
    draining_count: 0,
    quarantined_count: 1,
    offline_count: 0,
    vm_isolated_count: 1,
    trusted_local_warning_count: 1,
    active_leases_count: 1,
  },
};

const TASK_JOBS = {
  items: [
    {
      id: "0196f000-0000-7000-8000-000000000f01",
      workspace_id: WS_ID,
      repository_id: E2E_REPO_ID,
      repair_id: E2E_REPAIR_ID,
      version: 2,
      created_at: NOW,
      updated_at: NOW,
      kind: "repair.reproduce",
      resource_id: E2E_REPAIR_ID,
      state: "running",
      lease_epoch: 2,
      attempt: 2,
      max_attempts: 3,
      priority: 100,
      not_before: NOW,
      deadline: EXPIRES,
      logical_effect_key: "eff:reproduce:901",
      budget_key: "budget:session:901",
      correlation_id: "corr-job-run-01",
      leased_by_worker_id: WORKER_VM_ID,
      heartbeat_at: NOW,
      lease_expires_at: EXPIRES,
      recoverable: true,
      reconcile_required: false,
    },
    {
      id: "0196f000-0000-7000-8000-000000000f02",
      workspace_id: WS_ID,
      repository_id: E2E_REPO_ID,
      repair_id: E2E_REPAIR_ID,
      version: 4,
      created_at: NOW,
      updated_at: NOW,
      kind: "repair.verify",
      resource_id: E2E_REPAIR_ID,
      state: "dead_letter",
      lease_epoch: 3,
      attempt: 3,
      max_attempts: 3,
      priority: 50,
      not_before: NOW,
      deadline: EXPIRES,
      logical_effect_key: "eff:verify:preserve-77",
      budget_key: "budget:preserve-77",
      correlation_id: "corr-job-dlq-77",
      last_error_code: "runner_transient_io",
      last_error_detail: "Exhausted max_attempts=3.",
      recoverable: true,
      reconcile_required: false,
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
  summary: {
    max_running_repairs: 2,
    active_running_repairs: 2,
    queued_count: 14,
    leased_count: 1,
    running_count: 1,
    cancel_requested_count: 0,
    dead_letter_count: 2,
    workspace_paused: false,
    backpressure_active: true,
    transport_status: "healthy",
    transport_detail: null,
  },
};

const MEMBERS = {
  items: [
    {
      id: MEM_ADMIN_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      workspace_id: WS_ID,
      user_id: USER_ID,
      user: USER,
      role: "admin",
      repository_grants: [],
    },
    {
      id: MEM_BOB_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      workspace_id: WS_ID,
      user_id: "0196f000-0000-7000-8000-000000000902",
      user: {
        id: "0196f000-0000-7000-8000-000000000902",
        version: 1,
        created_at: NOW,
        updated_at: NOW,
        display_name: "Bob Reviewer",
        email: "bob@example.org",
        status: "active",
      },
      role: "reviewer",
      repository_grants: [E2E_REPO_ID],
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const INVITATIONS = {
  items: [
    {
      id: "0196f000-0000-7000-8000-000000000501",
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      workspace_id: WS_ID,
      email: "pending.dev@example.org",
      role: "viewer",
      repository_grants: [],
      expires_at: EXPIRES,
      status: "pending",
    },
  ],
  next_cursor: null,
  snapshot_at: NOW,
};

const RUN = {
  id: RUN_ID,
  workspace_id: WS_ID,
  repository_id: E2E_REPO_ID,
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  external_id: "8801",
  attempt_key: "8801:1",
  attempt_number: 1,
  provider: "github",
  repository_name: "acme/payments-service",
  head_sha: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f68801",
  head_sha_verified: true,
  ref: "refs/heads/main",
  event_type: "push",
  status: "completed",
  conclusion: "failure",
  jobs_complete: true,
  ingestion_state: "ingested",
  incomplete_reason: null,
  failed_job_count: 1,
  total_job_count: 1,
  artifact_count: 0,
  flaky_classification: "unknown",
  child_pipeline_ids: [],
};

const RUN_DETAIL = {
  run: RUN,
  jobs: RUN_JOBS.items,
  sibling_attempts: [],
  artifacts: [],
  fingerprints: [],
};

const CONNECTION = {
  id: GH_CONN_ID,
  workspace_id: WS_ID,
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  provider: "github",
  display_name: "Acme Production GitHub App",
  base_url: "https://api.github.com",
  auth_mode: "github_app",
  app_id: "340122",
  client_id: "Iv1.acme01",
  app_slug: "red2pr-acme",
  installation_id: "99001",
  account_login: "acme-corp",
  account_type: "Organization",
  status: "ready",
  status_detail: "GitHub App installation confirmed.",
  api_version: "2026-03-10",
  capabilities: {
    ci_read: "available",
    log_download: "available",
    artifact_download: "available",
    branch_write: "available",
    draft_review_create: "available",
    checks_write: "available",
    webhook_hmac: "available",
  },
  granted_permissions: {},
  missing_permissions: [],
  grant_review_required: false,
  secret_presence: { configured: true, secret_version: 1, updated_at: NOW },
  webhook_secret_presence: { configured: true, secret_version: 1, updated_at: NOW },
  checked_at: NOW,
  last_synced_at: NOW,
  revoked_at: null,
  flagged_hazard_repo_count: 0,
};

const NOTIFICATION = {
  id: "0196f000-0000-7000-8000-000000000701",
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  workspace_id: WS_ID,
  event_type: "provider.run.failed",
  severity: "error",
  title: "CI run failed on main",
  body: "payments-service workflow run 8801 failed.",
  read_at: null,
  repository_id: E2E_REPO_ID,
  repair_id: null,
  correlation_id: "corr-notif-1",
};

const API_TOKEN = {
  id: "0196f000-0000-7000-8000-000000000702",
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  workspace_id: WS_ID,
  owner_user_id: USER_ID,
  name: "readonly-ci",
  scopes: ["repairs:read"],
  repository_ids: [E2E_REPO_ID],
  expires_at: EXPIRES,
  revoked_at: null,
  last_used_at: null,
};

const AUDIT_RECORD = {
  id: "0196f000-0000-7000-8000-000000000703",
  version: 1,
  created_at: NOW,
  updated_at: NOW,
  workspace_id: WS_ID,
  actor: "user",
  action: "iam.api_token.created",
  target: "api_token:0196f000-0000-7000-8000-000000000702",
  decision: "allow",
  reason_code: "scoped_expiring_token",
  correlation_id: "e2e-audit-1",
  prev_hash: "0".repeat(64),
  entry_hash: "a".repeat(64),
};

const SECRET_METADATA = {
  active_kek_version: 1,
  items: [
    {
      id: "0196f000-0000-7000-8000-000000000704",
      purpose: "meta_inference",
      active_key_version: 1,
      kek_version: 1,
      configured: true,
      rotated_at: null,
      revoked_at: null,
      created_at: NOW,
      updated_at: NOW,
    },
  ],
};

const AGENT_PROFILES = {
  workspace_id: WS_ID,
  ready_for_repair_inference: true,
  suspension_reason: null,
  prohibited_capabilities: ["publish", "merge", "approve", "rotate_secret"],
  profiles: [
    {
      id: "0196f000-0000-7000-8000-000000001001",
      workspace_id: WS_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      role_key: "triage_diagnosis",
      display_name: "Triage & Diagnosis Agent",
      description: "Evidence-cited triage and reproduction plan.",
      model_id: "muse-spark-1.3",
      escalation_model_id: null,
      reasoning_effort: "medium",
      allowed_tools: ["read_file", "search_repo", "read_log_excerpt"],
      immutable_role_tool_ceiling: ["read_file", "search_repo", "read_log_excerpt"],
      max_steps: 6,
      max_tool_calls_per_step: 4,
      max_schema_repair_retries: 2,
      arbitrary_prompt_override_allowed: false,
      enabled: true,
      updated_by_user_id: null,
    },
    {
      id: "0196f000-0000-7000-8000-000000001002",
      workspace_id: WS_ID,
      version: 1,
      created_at: NOW,
      updated_at: NOW,
      role_key: "bounded_patch",
      display_name: "Bounded Patch Agent",
      description: "Baseline-gated minimal unified diff generation.",
      model_id: "muse-spark-1.3",
      escalation_model_id: null,
      reasoning_effort: "medium",
      allowed_tools: ["read_file", "apply_patch", "run_targeted_test"],
      immutable_role_tool_ceiling: ["read_file", "apply_patch", "run_targeted_test"],
      max_steps: 8,
      max_tool_calls_per_step: 4,
      max_schema_repair_retries: 2,
      arbitrary_prompt_override_allowed: false,
      enabled: true,
      updated_by_user_id: null,
    },
  ],
  tool_matrix: [
    {
      name: "read_file",
      category: "s20_allowed",
      description: "Read bounded pinned file slice.",
      permitted_for_diagnosis: true,
      permitted_for_patch: true,
      immutable_reason: "Allowlisted S-20 read tool.",
    },
  ],
};

const EMPTY_PAGE = { items: [], next_cursor: null, snapshot_at: NOW };

interface FixtureResponse {
  readonly status?: number;
  readonly body: unknown;
  readonly headers?: Record<string, string>;
}

const WS_PREFIX = `/api/v1/workspaces/${E2E_WORKSPACE_SLUG}`;

function problemFixture(detail: string): FixtureResponse {
  return {
    status: 404,
    body: {
      type: "https://red2pr.local/problems/not_found",
      title: "Not Found",
      status: 404,
      code: "not_found",
      detail,
      correlation_id: "e2e-corr-unhandled",
      errors: null,
    },
  };
}

function fixtureFor(
  method: string,
  pathname: string,
  anonymous = false,
  jobLogLines = 0,
  setupIncomplete = false,
): FixtureResponse | null {
  if (method !== "GET") {
    return null;
  }
  if (pathname === "/api/v1/me") {
    if (anonymous) {
      return {
        status: 401,
        body: {
          type: "https://red2pr.local/problems/unauthenticated",
          title: "Authentication required",
          status: 401,
          code: "unauthenticated",
          detail: "Sign in to continue.",
          correlation_id: "e2e-corr-anon",
          errors: null,
        },
      };
    }
    return { body: ME };
  }
  if (pathname === "/api/v1/auth/csrf") {
    return {
      body: { csrf_token: ME.csrf_token, bootstrap_claim_required: false },
    };
  }
  if (pathname === "/api/v1/system/capabilities") {
    return { body: { oidc_providers: [] } };
  }
  if (pathname === "/api/v1/system/status") return { body: SYSTEM_STATUS };
  if (pathname === "/api/v1/system/doctor") return { body: SYSTEM_DOCTOR };
  if (pathname === "/api/v1/system/workers") return { body: WORKER_FLEET };
  if (pathname === "/api/v1/system/backups") {
    return {
      body: {
        items: [{
          id: "0196f000-0000-7000-8000-000000000901",
          state: "succeeded",
          created_at: NOW,
          completed_at: NOW,
          manifest_digest: "d".repeat(64),
          size_bytes: 4096,
          object_count: 2,
          error_code: null,
        }],
        next_cursor: null,
        snapshot_at: NOW,
      },
    };
  }
  if (pathname === "/api/v1/workspaces") {
    return { body: { items: [WORKSPACE], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === WS_PREFIX) return { body: WORKSPACE };
  if (pathname === `${WS_PREFIX}/events`) {
    return {
      body: ": connected\n\n",
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
      },
    };
  }
  if (pathname === `${WS_PREFIX}/analytics`) return { body: ANALYTICS };
  if (pathname === `${WS_PREFIX}/repositories`) return { body: REPOSITORY_CATALOG };
  if (pathname === `${WS_PREFIX}/repositories/${E2E_REPO_ID}/policy`) {
    return { body: REPOSITORY_POLICY_STATE, headers: { ETag: '"v1"' } };
  }
  if (pathname === `${WS_PREFIX}/repositories/${E2E_REPO_ID}/model-fallback`) {
    return { body: null };
  }
  if (pathname === `${WS_PREFIX}/repositories/${E2E_REPO_ID}`) {
    return { body: REPOSITORY_DETAIL, headers: { ETag: '"v1"' } };
  }
  if (pathname.startsWith(`${WS_PREFIX}/repositories/`)) {
    return { body: REPOSITORY_DETAIL, headers: { ETag: '"v1"' } };
  }
  if (pathname === `${WS_PREFIX}/repairs`) {
    return { body: { items: [REPAIR], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/repairs/${E2E_REPAIR_ID}/diagnosis`) {
    return { body: DIAGNOSIS_EVIDENCE };
  }
  if (pathname === `${WS_PREFIX}/repairs/${E2E_REPAIR_ID}/patches`) {
    return { body: PATCH_EVIDENCE };
  }
  if (pathname === `${WS_PREFIX}/repairs/${E2E_REPAIR_ID}/verification`) {
    return { body: VERIFICATION_EVIDENCE };
  }
  if (pathname === `${WS_PREFIX}/repairs/${E2E_REPAIR_ID}/timeline`) {
    return { body: TIMELINE_EVIDENCE };
  }
  if (pathname.startsWith(`${WS_PREFIX}/repairs/`)) {
    return { body: REPAIR };
  }
  if (pathname === `${WS_PREFIX}/runs`) {
    return { body: { items: [RUN], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/runs/${RUN_ID}/jobs`) return { body: RUN_JOBS };
  if (pathname === `${WS_PREFIX}/runs/${RUN_ID}`) return { body: RUN_DETAIL };
  if (pathname.startsWith(`${WS_PREFIX}/runs/`)) return { body: RUN_DETAIL };
  if (pathname === `${WS_PREFIX}/jobs/${JOB_ID}/log`) {
    if (jobLogLines > 0) {
      const content = Array.from(
        { length: jobLogLines },
        (_unused, index) => `log line ${String(index + 1).padStart(6, "0")} payload`,
      ).join("\n");
      return {
        body: {
          ...JOB_LOG,
          content,
          next_offset: content.length,
          returned_bytes: content.length,
          total_bytes: content.length,
        },
      };
    }
    return { body: JOB_LOG };
  }
  if (pathname.startsWith(`${WS_PREFIX}/jobs/`)) return { body: JOB_LOG };
  if (pathname === `${WS_PREFIX}/publications`) {
    return { body: { items: [PUBLICATION], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/publications/${PUBLICATION_ID}`) {
    return { body: { publication: PUBLICATION, remote_check: REMOTE_CHECK } };
  }
  if (pathname.startsWith(`${WS_PREFIX}/publications/`)) {
    return { body: { publication: PUBLICATION, remote_check: REMOTE_CHECK } };
  }
  if (pathname === `${WS_PREFIX}/approvals`) return { body: APPROVALS };
  if (pathname === `${WS_PREFIX}/models`) {
    return { body: MODELS_STATE, headers: { ETag: '"v1"' } };
  }
  if (pathname === `${WS_PREFIX}/agent-profiles`) return { body: AGENT_PROFILES };
  if (pathname === `${WS_PREFIX}/integrations`) {
    return { body: { items: [CONNECTION], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname.startsWith(`${WS_PREFIX}/integrations/`)) {
    return { body: CONNECTION };
  }
  if (pathname === `${WS_PREFIX}/notifications`) {
    return { body: { items: [NOTIFICATION], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/notification-destinations`) {
    return { body: EMPTY_PAGE };
  }
  if (pathname === `${WS_PREFIX}/notification-deliveries`) {
    return { body: EMPTY_PAGE };
  }
  if (pathname === "/api/v1/me/notification-preferences") {
    return {
      body: {
        event_types: ["provider.run.failed", "repair.session.created"],
        min_severity: "warning",
        quiet_hours: null,
        timezone: "UTC",
        version: 1,
        workspace_id: WS_ID,
      },
    };
  }
  if (pathname === `${WS_PREFIX}/api-tokens`) {
    return { body: { items: [API_TOKEN], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/audit`) {
    return { body: { items: [AUDIT_RECORD], next_cursor: null, snapshot_at: NOW } };
  }
  if (pathname === `${WS_PREFIX}/release-exceptions`) {
    return { body: { items: [] } };
  }
  if (pathname === `${WS_PREFIX}/security/secrets`) {
    return { body: SECRET_METADATA };
  }
  if (pathname === "/api/v1/me/sessions") {
    return {
      body: {
        items: [
          {
            id: SESSION_ID,
            version: 1,
            created_at: NOW,
            updated_at: NOW,
            user_id: USER_ID,
            expires_at: EXPIRES,
            auth_strength: "mfa",
            step_up_at: NOW,
            grant_epoch: 1,
          },
        ],
        next_cursor: null,
        snapshot_at: NOW,
      },
    };
  }
  if (pathname === `${WS_PREFIX}/workers/readiness`) {
    return { body: WORKER_READINESS };
  }
  if (pathname === `${WS_PREFIX}/task-jobs`) return { body: TASK_JOBS };
  if (pathname.startsWith(`${WS_PREFIX}/task-jobs/`)) {
    const base = TASK_JOBS.items[1];
    return {
      body: { ...base, attempts_history: [], dead_letter_entry: null },
    };
  }
  if (pathname === `${WS_PREFIX}/members`) return { body: MEMBERS };
  if (pathname === `${WS_PREFIX}/invitations`) return { body: INVITATIONS };
  if (pathname === `${WS_PREFIX}/break-glass`) return { body: EMPTY_PAGE };
  if (pathname === "/api/v1/setup/consents") return { body: EMPTY_PAGE };
  if (pathname === "/api/v1/setup/endpoints") {
    return {
      body: { items: [], next_cursor: null, has_more: false, snapshot_at: NOW },
    };
  }
  if (pathname === "/api/v1/setup") {
    if (setupIncomplete) {
      return {
        body: {
          phase: "owner_claim",
          owner_claimed: false,
          completed_at: null,
          default_workspace_slug: null,
          checkpoint: "e2e-checkpoint",
          readiness: "not_ready",
          prerequisites: [],
          steps: [],
        },
      };
    }
    return {
      body: {
        phase: "readiness_review",
        owner_claimed: true,
        completed_at: NOW,
        default_workspace_slug: E2E_WORKSPACE_SLUG,
        checkpoint: "e2e-checkpoint",
        readiness: "not_ready",
        prerequisites: [],
        steps: [],
      },
    };
  }
  return null;
}

export interface JourneyApiRecorder {
  readonly unhandled: string[];
  /** Wall-clock ms when a big job-log fixture was last delivered (NFR-12). */
  jobLogDeliveredAt?: number;
}

/**
 * Intercepts every `/api/v1/**` request for this page. Matched GET routes
 * are fulfilled from the deterministic fixtures above; anything else is
 * recorded in `unhandled` and answered with a canonical Problem+JSON 404
 * so journeys fail loudly (and diagnosably) instead of silently passing
 * against an unintended error state.
 */
export async function installJourneyApi(
  page: Page,
  options: {
    readonly anonymous?: boolean;
    /** When > 0, job-log routes return this many synthetic lines (NFR-12). */
    readonly jobLogLines?: number;
    /** Render the setup wizard at its first (owner-claim) phase. */
    readonly setupIncomplete?: boolean;
  } = {},
): Promise<JourneyApiRecorder> {
  const recorder: JourneyApiRecorder = { unhandled: [] };
  // Hermetic fonts: Astryx CSS pulls Figtree from Google Fonts at runtime;
  // the sandbox may not reach it (intermittent failed requests in CI).
  // Stub both hosts empty so journeys render on the system font stack
  // with zero external network dependence.
  await page.route("**fonts.googleapis.com/**", async (route) => {
    await route.fulfill({ contentType: "text/css", body: "" });
  });
  await page.route("**fonts.gstatic.com/**", async (route) => {
    await route.fulfill({ contentType: "font/woff2", body: Buffer.alloc(0) });
  });
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const fixture = fixtureFor(
      method,
      url.pathname,
      options.anonymous === true,
      options.jobLogLines ?? 0,
      options.setupIncomplete === true,
    );
    if (
      (options.jobLogLines ?? 0) > 0 &&
      url.pathname.includes("/jobs/") &&
      url.pathname.endsWith("/log")
    ) {
      recorder.jobLogDeliveredAt = Date.now();
    }
    // WebKit enforces CORS even for route-fulfilled same-origin requests
    // (notably the /events EventSource, whose reconnect loop otherwise
    // surfaces intermittent access-control page errors). Echo the Origin
    // with credentials so credentialed same-origin reads stay legal.
    // WebKit EventSource reconnects sometimes omit the Origin header;
    // echoing only when present intermittently fails its access-control
    // check and surfaces a page error (PAND-43 WebKit leg). These are
    // same-origin local fixtures, so fall back to the request URL origin.
    const origin = request.headers()["origin"] ?? url.origin;
    const corsHeaders: Record<string, string> = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Credentials": "true",
    };
    if (fixture === null) {
      recorder.unhandled.push(`${method} ${url.pathname}`);
      const problem = problemFixture(
        `No E2E fixture for ${method} ${url.pathname}`,
      );
      await route.fulfill({
        status: problem.status,
        contentType: "application/problem+json",
        headers: { "X-Correlation-Id": "e2e-corr-unhandled", ...corsHeaders },
        body: JSON.stringify(problem.body),
      });
      return;
    }
    const isEventStream = url.pathname.endsWith("/events");
    await route.fulfill({
      status: fixture.status ?? 200,
      contentType: isEventStream
        ? "text/event-stream; charset=utf-8"
        : "application/json",
      headers: {
        "X-Correlation-Id": "e2e-corr",
        ...corsHeaders,
        ...(fixture.headers ?? {}),
      },
      body:
        typeof fixture.body === "string"
          ? fixture.body
          : JSON.stringify(fixture.body),
    });
  });
  return recorder;
}

export function expectNoUnhandledJourneyApi(recorder: JourneyApiRecorder): void {
  expect(
    recorder.unhandled,
    "Journey made API requests with no deterministic fixture (add shapes to e2e/fixtures.ts)",
  ).toEqual([]);
}
