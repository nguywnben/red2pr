export const GITHUB_REPO_URL = "https://github.com/nguywnben/red2pr";

export const DOC_LINKS = {
  repo: GITHUB_REPO_URL,
  latestRelease: `${GITHUB_REPO_URL}/releases`,
  license: `${GITHUB_REPO_URL}/blob/main/LICENSE`,
  ghcrControl: "https://github.com/users/nguywnben/packages/container/package/red2pr-control",
  ghcrWorker: "https://github.com/users/nguywnben/packages/container/package/red2pr-worker",
  quickstartGuide: `${GITHUB_REPO_URL}/blob/main/docs/QUICKSTART_AND_USER_GUIDE.md`,
  specIndex: `${GITHUB_REPO_URL}/blob/main/docs/00_INDEX.md`,
  architecture: `${GITHUB_REPO_URL}/blob/main/docs/05_SYSTEM_ARCHITECTURE.md`,
  metaAgent: `${GITHUB_REPO_URL}/blob/main/docs/09_AI_AGENT_META.md`,
  verification: `${GITHUB_REPO_URL}/blob/main/docs/11_REPAIR_VERIFICATION.md`,
  securityDoc: `${GITHUB_REPO_URL}/blob/main/docs/14_SECURITY_IDENTITY.md`,
  cliOps: `${GITHUB_REPO_URL}/blob/main/docs/16_OPERATIONS_CLI.md`,
  adrDecisions: `${GITHUB_REPO_URL}/blob/main/docs/20_DECISIONS_ADR.md`,
  progressLedger: `${GITHUB_REPO_URL}/blob/main/docs/23_PROGRESS.md`,
  evidenceLedger: `${GITHUB_REPO_URL}/blob/main/docs/33_RELEASE_EVIDENCE_LEDGER.md`,
  securityPolicy: `${GITHUB_REPO_URL}/blob/main/SECURITY.md`,
  contributing: `${GITHUB_REPO_URL}/blob/main/CONTRIBUTING.md`,
  changelog: `${GITHUB_REPO_URL}/blob/main/CHANGELOG.md`,
} as const;

export interface HeroPillar {
  readonly code: string;
  readonly title: string;
  readonly detail: string;
}

export const HERO_PILLARS: readonly HeroPillar[] = [
  {
    code: "Reproduce first",
    title: "Red-to-green, exact-commit proof",
    detail: "Baseline failure confirmed before any candidate diff can advance.",
  },
  {
    code: "Isolated sandbox",
    title: "Zero-credential sandboxes",
    detail: "No GitHub/GitLab tokens, AI provider keys, or host Docker sockets in execution.",
  },
  {
    code: "Signed proof",
    title: "Cryptographically signed evidence",
    detail: "Verification verdicts are signed by the platform—language models never self-certify.",
  },
  {
    code: "Human approval",
    title: "Draft PRs only",
    detail: "Never auto-merges or bypasses repository branch protection.",
  },
];

export interface ContrastRow {
  readonly dimension: string;
  readonly conventionalBot: string;
  readonly red2prApproach: string;
  readonly guardrailLabel: string;
}

export const CONTRAST_ROWS: readonly ContrastRow[] = [
  {
    dimension: "Baseline reproduction",
    conventionalBot:
      "Guesses patches directly from truncated CI logs without ever reproducing the failing commit.",
    red2prApproach:
      "Checks out the exact base commit in Sandbox A and confirms deterministic red failure. Unreproduced runs stop at diagnosis.",
    guardrailLabel: "Baseline reproduction check",
  },
  {
    dimension: "Test suite integrity",
    conventionalBot:
      "Deletes assertions, skips failing cases, or loosens snapshots merely to force a green exit code.",
    red2prApproach:
      "Enforces anti-test-weakening checks and protected-path rules before signing local proof.",
    guardrailLabel: "Test-integrity guard",
  },
  {
    dimension: "Secrets & outbound inference",
    conventionalBot:
      "Forwards raw build logs, tokens, and private source context to external APIs without cost ceilings.",
    red2prApproach:
      "Redacts secrets before storage or model calls, checks per-repository consent for outbound AI use, and reserves USD budgets atomically.",
    guardrailLabel: "Secret redaction & budgets",
  },
  {
    dimension: "Transient & infra failures",
    conventionalBot:
      "Hallucinates unrelated code edits during registry outages, flaky tests, or expired credentials.",
    red2prApproach:
      "Classifies flaky, credential, runner, and unsupported failures explicitly—abstaining instead of fabricating diffs.",
    guardrailLabel: "Safe abstention",
  },
  {
    dimension: "Branch & merge safety",
    conventionalBot:
      "Pushes commits to active branches or auto-merges before exact-commit remote checks finish.",
    red2prApproach:
      "Opens Draft PRs/MRs on isolated repair branches after policy or multi-factor step-up approval, then reconciles remote CI on the exact head commit.",
    guardrailLabel: "Draft-only publication",
  },
];

export interface PipelineStage {
  readonly step: string;
  readonly id: string;
  readonly shortTitle: string;
  readonly title: string;
  readonly proofGrade: string;
  readonly proofTone: "neutral" | "info" | "success";
  readonly summary: string;
  readonly invariant: string;
  readonly abstentionPath: string;
  readonly artifacts: readonly string[];
}

export const PIPELINE_STAGES: readonly PipelineStage[] = [
  {
    step: "01",
    id: "ingest",
    shortTitle: "Ingest & Redact",
    title: "Webhook or polling intake with pre-storage secret scrubbing",
    proofGrade: "No proof yet",
    proofTone: "neutral",
    summary:
      "Verified GitHub App webhooks and signature-verified GitLab webhooks (GitLab 19.1+ signed mode; 17.4+ as a legacy candidate)—or a resumable 60-second local poller—collect failed workflow runs and job logs. Logs are scrubbed for secrets before encrypted storage or display, while workflow scanners flag unsafe pull_request_target hazards.",
    invariant: "Secrets are scrubbed before persistence, UI rendering, or model prompts.",
    abstentionPath:
      "Repositories in Monitor mode or flagged for unsafe workflows record diagnostics without scheduling autonomous repair.",
    artifacts: ["Verified webhook intake", "Redacted log chunks", "Workflow hazard check"],
  },
  {
    step: "02",
    id: "diagnose",
    shortTitle: "Meta Muse Diagnosis",
    title: "Structured root-cause localization under atomic USD budgets",
    proofGrade: "No proof yet",
    proofTone: "neutral",
    summary:
      "Meta Muse Spark (meta/muse-spark-1.3) analyzes redacted logs and allowed repository slices to localize the failure cause and surface explicit uncertainties, with optional consented escalation to Meta Muse Wonder (meta/muse-wonder-1.0) for complex multi-file faults.",
    invariant: "Requires active repository consent for outbound AI use and an atomically reserved USD budget.",
    abstentionPath:
      "Flaky, infrastructure, credential, or unpriced-model conditions abstain cleanly rather than guessing a patch.",
    artifacts: ["Structured root-cause report", "Explicit uncertainty notes", "Cost ledger entry"],
  },
  {
    step: "03",
    id: "repro",
    shortTitle: "Sandbox A Repro",
    title: "Zero-credential baseline reproduction at the exact base commit",
    proofGrade: "Baseline confirmed",
    proofTone: "info",
    summary:
      "An enrolled isolated worker materializes a sanitized source archive at the exact base commit and runs allowlisted test commands to confirm deterministic red failure before any candidate patch is evaluated.",
    invariant: "The sandbox receives no source-write tokens, no AI provider keys, and no host Docker socket.",
    abstentionPath:
      "If the baseline passes or cannot be reproduced deterministically, publication is blocked and the repair stops at diagnosis.",
    artifacts: ["Reproduction fidelity report", "Baseline failure receipt", "Read-only tenant cache check"],
  },
  {
    step: "04",
    id: "verify",
    shortTitle: "Verification Gates",
    title: "Deterministic sandbox verification & signed evidence",
    proofGrade: "Verified locally",
    proofTone: "success",
    summary:
      "Bounded candidate diffs run in Sandbox B across seven local checks: baseline failure reproduced, patched tests pass, regression suite passes, diff integrity holds, security scans are clean, reproduction fidelity is comparable, and policy and authorization requirements are satisfied. An eighth check follows publication, when remote CI passes on the exact head commit.",
    invariant: "Only deterministic executor results and integrity checks can advance proof to verified locally.",
    abstentionPath:
      "Patches that touch forbidden paths, exceed diff limits, or weaken test assertions are rejected with full audit context.",
    artifacts: ["Gate-by-gate verdicts", "SHA-256 patch fingerprint", "Signed evidence manifest"],
  },
  {
    step: "05",
    id: "approval",
    shortTitle: "Policy & Step-Up",
    title: "Repository policy & human step-up authorization",
    proofGrade: "Verified locally",
    proofTone: "success",
    summary:
      "The policy engine evaluates the pinned repository policy across Monitor, Approval, and Auto-Repair modes. Sensitive changes or Approval mode pause for review and a fresh multi-factor confirmation that expires after five minutes.",
    invariant: "Telegram and MCP surfaces issue intent links only—privileged confirmation completes in the authenticated web console.",
    abstentionPath:
      "Rejected or expired approvals transition cleanly without mutating remote branches.",
    artifacts: ["Pinned policy revision check", "Step-up confirmation receipt", "Audit record"],
  },
  {
    step: "06",
    id: "publish",
    shortTitle: "Draft PR & Remote CI",
    title: "Draft PR/MR publication & exact-commit remote CI check",
    proofGrade: "Verified remotely",
    proofTone: "success",
    summary:
      "A narrow publisher pushes an isolated repair branch and opens a Draft PR or Draft MR with the verification summary. Remote CI tracking checks every required provider check against the exact published head commit.",
    invariant: "Never auto-merges; proof advances to verified remotely only when all required checks pass on the exact head commit.",
    abstentionPath:
      "If a human pushes new commits or a required remote check fails, remote verification stays distinct from local proof.",
    artifacts: ["Draft PR / MR on an isolated repair branch", "Exact head commit binding", "Required-check set receipt"],
  },
];

export interface ShowcaseTab {
  readonly id: string;
  readonly label: string;
  readonly eyebrow: string;
  readonly title: string;
  readonly description: string;
  readonly highlights: readonly string[];
  readonly lightFile: string;
  readonly darkFile: string;
  readonly width: number;
  readonly height: number;
  readonly routeLabel: string;
  readonly statusBadge: string;
  readonly statusTone: "success" | "info" | "neutral";
  readonly alt: string;
}

export const SHOWCASE_TABS: readonly ShowcaseTab[] = [
  {
    id: "overview",
    label: "Overview & Ledger",
    eyebrow: "Workspace Overview",
    title: "Track every repair stage with explicit denominators and USD spend.",
    description:
      "See the full 8-stage funnel from Ingested through Remotely Verified alongside local, remote, pending, unknown, and abstained outcomes—backed by an atomically reserved USD usage ledger.",
    highlights: [
      "8-stage funnel with exact numerator/denominator tables",
      "Settled vs. estimated unsettled USD inference accounting",
      "First-class visibility into abstained and unknown outcomes",
    ],
    lightFile: "hero-overview-light.png",
    darkFile: "hero-overview-dark.png",
    width: 2720,
    height: 3458,
    routeLabel: "/w/acme-platform/overview",
    statusBadge: "8-stage funnel",
    statusTone: "info",
    alt: "Red2PR Workspace Overview screen displaying the 8-stage repair funnel, denominator table, outcome counts, and USD Meta Muse cost ledger",
  },
  {
    id: "repositories",
    label: "Repository Safety",
    eyebrow: "Repository Safety",
    title: "Onboard in Monitor mode by default and catch workflow hazards early.",
    description:
      "Synchronize GitHub App and GitLab repositories with scoped access grants, inspect workflow hazards before enabling autonomous modes, and preview bulk policy updates safely.",
    highlights: [
      "Per-repository Monitor, Approval, and Auto-Repair operating modes",
      "Automated workflow scanner flags unsafe pull_request_target workflows",
      "Optimistic concurrency checks and dry-run historical policy previews",
    ],
    lightFile: "repositories-light.png",
    darkFile: "repositories-dark.png",
    width: 2720,
    height: 1720,
    routeLabel: "/w/acme-platform/repositories",
    statusBadge: "Workflow hazard scan",
    statusTone: "neutral",
    alt: "Red2PR Repository Catalog screen showing Approval, Auto-Repair, and Monitor modes plus workflow hazard detection",
  },
  {
    id: "diagnosis",
    label: "Muse Diagnosis",
    eyebrow: "Root-Cause Analysis",
    title: "Pinpoint the regression commit—and surface what still needs review.",
    description:
      "Meta Muse Spark localizes failure causes against sanitized logs and bounded code context while separating phase, local proof grade, and remote publication state.",
    highlights: [
      "Independent badges for proof grade, remote CI status, and session phase",
      "Root-cause localization tied to concrete files, symbols, and commits",
      "Explicit Uncertainties section highlights downstream reviewer checks",
    ],
    lightFile: "repair-diagnosis-light.png",
    darkFile: "repair-diagnosis-dark.png",
    width: 2720,
    height: 1720,
    routeLabel: "/w/acme-platform/repairs/0196f000",
    statusBadge: "locally verified",
    statusTone: "success",
    alt: "Red2PR Repair 0196f000 Cause tab showing Meta Muse Spark localization of a Decimal rounding regression and explicit reviewer uncertainties",
  },
  {
    id: "verification",
    label: "Verification Proof",
    eyebrow: "Deterministic Proof",
    title: "Every local verification gate, inspected and cryptographically signed.",
    description:
      "Before a repair reaches the policy gate, Red2PR persists evidence for the reproduced baseline failure, patched and regression test suites, diff integrity, security scans, reproduction fidelity, and policy and authorization checks.",
    highlights: [
      "Baseline failure reproduced before any patch is evaluated",
      "Patched tests, regression suite, diff integrity, and security scans all pass",
      "Signed evidence manifest verified before publication",
    ],
    lightFile: "verification-proof-light.png",
    darkFile: "verification-proof-dark.png",
    width: 2720,
    height: 1720,
    routeLabel: "/w/acme-platform/repairs/0196f000?tab=verification",
    statusBadge: "All local gates passed",
    statusTone: "success",
    alt: "Red2PR Deterministic Verification tab showing passed local verification gates and the SHA-256 patch fingerprint",
  },
  {
    id: "draft-pr",
    label: "Draft PR & Remote CI",
    eyebrow: "Publication & Remote CI",
    title: "Draft reviews only, verified against the exact published commit.",
    description:
      "Inspect open Draft PRs/MRs on isolated repair branches, confirm required remote checks passed on the exact head commit, and trigger audited provider reconciliation.",
    highlights: [
      "Opens Draft PRs/MRs only—autonomous merge is architecturally absent",
      "Binds remote CI verification to the exact 40-character head commit",
      "Audited manual reconciliation with explicit operator reason logging",
    ],
    lightFile: "draft-pr-workflow-light.png",
    darkFile: "draft-pr-workflow-dark.png",
    width: 2720,
    height: 2056,
    routeLabel: "/w/acme-platform/prs",
    statusBadge: "Remote CI passed",
    statusTone: "success",
    alt: "Red2PR Pull Requests screen showing published Draft PRs, exact head commit binding, and passed remote CI checks",
  },
];

export const SAMPLE_VERIFIED_DIFF = `--- a/src/billing/proration.py
+++ b/src/billing/proration.py
@@ -41,8 +41,8 @@ def quantize_credit_note(unit_delta: Decimal, seats: int):
     subtotal = unit_delta * Decimal(seats)
     # Preserve pre-7c4e91f2a8b0 half-up rounding before tax aggregation
-    return subtotal.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
+    return subtotal.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)`;

export interface CapabilityItem {
  readonly eyebrow: string;
  readonly title: string;
  readonly body: string;
  readonly specs: readonly string[];
}

export const CAPABILITY_ITEMS: readonly CapabilityItem[] = [
  {
    eyebrow: "AI Diagnosis & Cost Controls",
    title: "Dual-model reasoning with strict cost & consent controls",
    body: "Pairs meta/muse-spark-1.3 for fast triage and patch synthesis with optional meta/muse-wonder-1.0 escalation. Enforces per-repository outbound consent, strips model reasoning traces before storage, uses catalog pricing, and caps spend with a row-locked USD budget ledger.",
    specs: ["meta/muse-spark-1.3 & muse-wonder-1.0", "Row-locked USD budget ledger", "Pre-send secret redaction"],
  },
  {
    eyebrow: "Repository Governance",
    title: "Versioned policies & dry-run simulator",
    body: "Control branch allowlists, path globs, maximum diff lines, and sensitive lockfile or workflow gates via versioned policies. Test policy changes against historical runs before switching a repository out of Monitor mode.",
    specs: ["Monitor / Approval / Auto-Repair", "Dry-run policy preview", "Workflow hazard guard"],
  },
  {
    eyebrow: "Operator Surfaces",
    title: "Astryx web console, CLI, Telegram intents & scoped MCP",
    body: "Operate through a 21-screen React 19 + Meta Astryx Neutral console with live updates, the unified red2pr CLI, signed webhooks, Telegram notifications with web-confirmed intents, and a scoped MCP adapter.",
    specs: ["21 console screens with live updates", "red2pr status / doctor / backup", "Read & intent-scoped MCP"],
  },
  {
    eyebrow: "Security & Tenant Isolation",
    title: "Row-level tenant isolation & tamper-evident audit trails",
    body: "Backed by PostgreSQL 16 with row-level security across 99 tables, strong password hashing and multi-factor sign-in, encrypted artifact storage, hardened outbound-request pinning, and hash-chained audit logs.",
    specs: ["PostgreSQL 16 row-level isolation", "Multi-factor sign-in & step-up", "Encrypted storage & audit chain"],
  },
];

export interface QuickStartCommandTab {
  readonly id: string;
  readonly label: string;
  readonly language: "bash" | "plaintext";
  readonly title: string;
  readonly caption: string;
  readonly code: string;
}

export const QUICKSTART_TABS: readonly QuickStartCommandTab[] = [
  {
    id: "posix",
    label: "Linux / macOS (Bash)",
    language: "bash",
    title: "scripts/quickstart.sh",
    caption:
      "Boots a confined PostgreSQL 16 instance with every database migration and row-level security enabled, the FastAPI control plane, and the built Astryx web UI on http://127.0.0.1:4280. On macOS this is an uncertified local evaluation: physical Mac hosts have not been certified, and Linux is the verified path.",
    code: `git clone https://github.com/nguywnben/red2pr.git
cd red2pr
./scripts/quickstart.sh`,
  },
  {
    id: "windows",
    label: "Windows (PowerShell)",
    language: "bash",
    title: "scripts\\quickstart.ps1",
    caption:
      "Uncertified local evaluation on Windows: physical Windows hosts have not been certified. Preserves local state in .local-data/red2pr and prints a one-use 15-minute /setup#bootstrap_token=... owner claim link.",
    code: `git clone https://github.com/nguywnben/red2pr.git
cd red2pr
powershell -NoProfile -ExecutionPolicy Bypass -File .\\scripts\\quickstart.ps1`,
  },
  {
    id: "containers",
    label: "Containers (GHCR)",
    language: "bash",
    title: "GitHub Container Registry · v1.1.0 Standard Release",
    caption:
      "Non-root (10001:10001) OCI packages Cosign-signed by digest; SHA-256 digests are listed in container-images.txt in the release assets. The :1.1.0 Standard Release images publish from the tagged v1.1.0 release run; until that tag lands, the published :1.0.0 images from the v1.0.0 release remain available.",
    code: `# :1.1.0 images publish from the tagged v1.1.0 Standard Release run
# Until the tag lands, use the published v1.0.0 fallbacks instead:
# docker pull ghcr.io/nguywnben/red2pr-control:1.0.0
# docker pull ghcr.io/nguywnben/red2pr-worker:1.0.0
docker pull ghcr.io/nguywnben/red2pr-control:1.1.0
docker pull ghcr.io/nguywnben/red2pr-worker:1.1.0

# Verify non-root read-only container wiring locally
docker run --rm --user 10001:10001 --read-only \\
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \\
  ghcr.io/nguywnben/red2pr-worker:1.1.0 --check-wiring`,
  },
  {
    id: "verify",
    label: "Preflight & CLI Doctor",
    language: "bash",
    title: "Non-destructive preflight & operator health check",
    caption:
      "Run a read-only dependency check, an isolated temporary smoke stack, or inspect live subsystem health with the red2pr CLI.",
    code: `# Preflight wiring or disposable end-to-end smoke test (Linux verified; macOS uncertified)
./scripts/quickstart.sh --check-only
./scripts/quickstart.sh --smoke-test

# With the stack running on http://127.0.0.1:4280
RED2PR_API_URL=http://127.0.0.1:4280 uv run red2pr status
RED2PR_API_URL=http://127.0.0.1:4280 uv run red2pr doctor`,
  },
];
