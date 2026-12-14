import React from "react";
import { ArrowUpRightIcon, ShieldIcon } from "../components/Icons";
import { DOC_LINKS } from "../data/productContent";

export function ArchitectureSection(): React.JSX.Element {
  return (
    <section
      id="architecture"
      className="r2p-section r2p-section--subtle"
      aria-labelledby="architecture-heading"
    >
      <div className="r2p-container">
        <div className="r2p-section-header r2p-section-header--split">
          <div>
            <p className="r2p-kicker">Separated Trust Boundaries</p>
            <h2 id="architecture-heading" className="r2p-section-title">
              Strict privilege separation enforced at compile time and runtime.
            </h2>
          </div>
          <p className="r2p-section-desc">
            Repository code, dependency hooks, CI logs, and webhook payloads are treated as
            untrusted inputs. Compile-time boundary checks and mutually authenticated worker
            connections isolate orchestration, credentials, and execution.
          </p>
        </div>

        <div className="r2p-zones-grid" aria-label="Red2PR separated trust boundaries">
          <article className="r2p-zone-panel">
            <div className="r2p-zone-head">
              <span className="r2p-zone-badge">Control Plane</span>
              <span className="r2p-zone-subtitle">Console, API &amp; State</span>
            </div>
            <h3>State, Policy &amp; Tenant Isolation</h3>
            <p>
              Hosts the React 19 + Astryx web console, the public API, deterministic state
              machines, and PostgreSQL 16 with row-level security across 99 tables.
            </p>
            <ul className="r2p-zone-list">
              <li>Strong password hashing, multi-factor sign-in &amp; step-up confirmation</li>
              <li>Immutable policy revisions &amp; hash-chained audit trail</li>
              <li>Encrypted local or S3-compatible artifact store</li>
            </ul>
          </article>

          <article className="r2p-zone-panel">
            <div className="r2p-zone-head">
              <span className="r2p-zone-badge">Privileged Brokers</span>
              <span className="r2p-zone-subtitle">Secrets, Redaction &amp; Egress</span>
            </div>
            <h3>Custody, Redaction &amp; Egress</h3>
            <p>
              The only boundary holding encrypted provider secrets and AI provider keys, behind a
              hardened outbound-request proxy with DNS pinning.
            </p>
            <ul className="r2p-zone-list">
              <li>AI inference broker: secret redaction, consent checks &amp; USD budget ledger</li>
              <li>Secret broker: encrypted key storage &amp; provider tokens</li>
              <li>Publisher: idempotent Draft PR/MR creation only</li>
            </ul>
          </article>

          <article className="r2p-zone-panel r2p-zone-panel--accent">
            <div className="r2p-zone-head">
              <span className="r2p-zone-badge r2p-zone-badge--accent">Isolated Worker</span>
              <span className="r2p-zone-subtitle">Sandbox A / B Execution</span>
            </div>
            <h3>Isolated Sandbox A / B</h3>
            <p>
              The worker connects over mutually authenticated TLS to run signed jobs in ephemeral
              sandboxes with no access to hosts or credentials.
            </p>
            <ul className="r2p-zone-list">
              <li>Zero GitHub/GitLab write tokens &amp; zero AI provider keys</li>
              <li>No shared host Docker socket; sanitized source archives</li>
              <li>Signed execution results verified by the control plane</li>
            </ul>
          </article>
        </div>

        <div className="r2p-transparency-grid">
          <div className="r2p-transparency-card">
            <div className="r2p-transparency-title">
              <ShieldIcon size={18} />
              <h3>Role of Meta Technologies vs. Red2PR</h3>
            </div>
            <p>
              <strong>Meta Model API</strong> (<code>meta/muse-spark-1.3</code>,{" "}
              <code>meta/muse-wonder-1.0</code>) powers root-cause localization and candidate patch
              synthesis, while <strong>Meta Astryx</strong> (<code>0.7.4</code>) provides accessible
              Neutral-theme UI primitives. Red2PR independently engineers the separated trust
              boundaries, pre-send secret redaction, atomic USD budget ledger, seven local
              deterministic verification gates plus an eighth remote CI check, and Draft PR
              governance.
            </p>
          </div>

          <div className="r2p-transparency-card">
            <div className="r2p-transparency-title">
              <span className="r2p-status-dot" aria-hidden="true" />
              <h3>v1.1.0 Standard Release verified</h3>
            </div>
            <p>
              Red2PR <code>v1.0.0</code> has been released. The 21-screen console, CLI, provider
              adapters, installers, and container images are implemented and verified on Linux,
              Docker, CI, and in a real browser. Version 1.1.0 is the Standard Release, verified
              on Linux. This page does not certify webhook burst performance on an 8-core
              reference machine, live corporate single sign-on, or live compatibility with
              provider accounts and notification channels: those live runs have not been
              completed and are not claimed here. Physical macOS/Windows hosts, a 30-day uptime
              observation, the hardware
              signing ceremony, and the external security audit have not been run yet either and
              are not claimed here. Self-hosted deployments send data to your configured AI
              provider endpoint only with repository consent when AI diagnosis is enabled.
            </p>
            <a
              href={DOC_LINKS.evidenceLedger}
              target="_blank"
              rel="noopener noreferrer"
              className="r2p-inline-doc-link"
            >
              <span>Inspect the verification ledger</span>
              <ArrowUpRightIcon size={14} />
            </a>
          </div>
        </div>
      </div>
    </section>
  );
}
