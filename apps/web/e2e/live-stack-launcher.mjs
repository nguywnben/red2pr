#!/usr/bin/env node
/**
 * Live-stack launcher for Playwright (PAND-23).
 *
 * Spawns the real single-origin developer stack (`scripts/dev_stack.py up`:
 * pgserver PostgreSQL 16 + Alembic head + FastAPI serving the built
 * apps/web/dist bundle) on a free loopback port, captures the one-use
 * bootstrap claim URL printed by the stack banner, and publishes
 * { baseUrl, bootstrapUrl } to RED2PR_E2E_LIVE_STATE_FILE for
 * e2e/live-stack.spec.ts. No fixtures or mocks are involved: the browser
 * talks to the real control plane exactly like a local operator would.
 *
 * Prerequisites: `uv sync --frozen` at the repo root (provides
 * .venv/bin/python) and a built web bundle (`pnpm build` at the repo root).
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const launcherDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(launcherDir, "..", "..", "..");

const port = Number(process.env.RED2PR_E2E_LIVE_PORT ?? "");
const stateFile = process.env.RED2PR_E2E_LIVE_STATE_FILE ?? "";
if (!Number.isInteger(port) || port <= 0 || !stateFile) {
  console.error(
    "[live-stack] RED2PR_E2E_LIVE_PORT and RED2PR_E2E_LIVE_STATE_FILE are required " +
      "(set them via playwright.config.ts webServer env).",
  );
  process.exit(2);
}

const pythonCandidates = [
  path.join(repoRoot, ".venv", "bin", "python"),
  path.join(repoRoot, ".venv", "Scripts", "python.exe"),
];
const python = pythonCandidates.find((candidate) => existsSync(candidate));
if (python === undefined) {
  console.error(
    "[live-stack] No Python venv found at .venv under the repo root. " +
      "Run `uv sync --frozen` first (the e2e-a11y CI job does this).",
  );
  process.exit(2);
}

const keepData = process.env.RED2PR_E2E_KEEP_LIVE_DATA === "1";
const providedDataDir = process.env.RED2PR_E2E_LIVE_DATA_DIR ?? "";
const dataDir = providedDataDir
  ? path.resolve(providedDataDir)
  : await mkdtemp(path.join(os.tmpdir(), "red2pr-e2e-live-"));
const baseUrl = `http://127.0.0.1:${String(port)}`;

const pythonPathEntries = [
  path.join(repoRoot, "packages", "py-contracts", "src"),
  path.join(repoRoot, "apps", "control-plane", "src"),
  path.join(repoRoot, "apps", "worker-supervisor", "src"),
  path.join(repoRoot, "apps", "cli", "src"),
  process.env.PYTHONPATH ?? "",
].filter((entry) => entry.length > 0);

const child = spawn(
  python,
  [
    path.join(repoRoot, "scripts", "dev_stack.py"),
    "up",
    "--host",
    "127.0.0.1",
    "--port",
    String(port),
    "--data-dir",
    dataDir,
  ],
  {
    // Explicit environment allowlist: inheriting the full shell env would
    // let a polluted RED2PR_ADMIN_DATABASE_URL / RED2PR_DATABASE_URL
    // silently redirect the "live" stack to an external database (and
    // leak unrelated secrets into the child). PYTHONPATH is constructed
    // above; everything else the stack needs it creates itself.
    env: {
      ...Object.fromEntries(
        [
          "PATH",
          "HOME",
          "TMPDIR",
          "TEMP",
          "TMP",
          "LANG",
          "LC_ALL",
          "TZ",
          "XDG_RUNTIME_DIR",
          "SystemRoot",
        ]
          .map((key) => [key, process.env[key]])
          .filter(([, value]) => value !== undefined),
      ),
      PYTHONPATH: pythonPathEntries.join(path.delimiter),
    },
    stdio: ["ignore", "pipe", "pipe"],
  },
);

let stdoutBuffer = "";
let stateWritten = false;
let shuttingDown = false;
const outputTail = [];

const BOOTSTRAP_TOKEN_PATTERN = /(bootstrap_token=)[^\s"']*/g;

function redactLine(line) {
  // The ready banner carries the live one-use claim URL; never echo the
  // token value into terminal/CI logs (defense mirrors the banner's own
  // "do not share logs" handling in dev_stack.py).
  return line.replace(BOOTSTRAP_TOKEN_PATTERN, "$1<redacted>");
}

function recordOutput(chunk, stream) {
  const text = chunk.toString("utf8");
  for (const line of text.split(/\r?\n/)) {
    if (line.length > 0) {
      const safeLine = redactLine(line);
      outputTail.push(safeLine);
      if (outputTail.length > 60) outputTail.shift();
      console.error(`[live-stack] ${stream} ${safeLine}`);
    }
  }
  stdoutBuffer += text;
  if (stdoutBuffer.length > 64_384) {
    stdoutBuffer = stdoutBuffer.slice(-32_768);
  }
}
child.stdout.on("data", (chunk) => recordOutput(chunk, "stdout"));
child.stderr.on("data", (chunk) => recordOutput(chunk, "stderr"));

function findBootstrapUrl() {
  const match = /https?:\/\/[^\s"']*\/setup#[^\s"']*bootstrap_token=[^\s"']*/.exec(
    stdoutBuffer,
  );
  return match?.[0] ?? null;
}

async function writeState(bootstrapUrl) {
  // State file carries the one-use bootstrap URL: owner-only directory
  // and file modes so other local users cannot claim the stack first.
  await mkdir(path.dirname(stateFile), { recursive: true, mode: 0o700 });
  const tmpFile = `${stateFile}.tmp`;
  await writeFile(
    tmpFile,
    `${JSON.stringify({ baseUrl, bootstrapUrl, dataDir }, null, 2)}\n`,
    { encoding: "utf8", mode: 0o600 },
  );
  await rename(tmpFile, stateFile);
  stateWritten = true;
  console.error(`[live-stack] ready at ${baseUrl} (state: ${stateFile})`);
}

async function waitForReady() {
  const deadline = Date.now() + 180_000;
  while (Date.now() < deadline && !shuttingDown) {
    const bootstrapUrl = findBootstrapUrl();
    if (bootstrapUrl !== null) {
      try {
        const response = await fetch(`${baseUrl}/api/v1/system/health`);
        if (response.ok) {
          await writeState(bootstrapUrl);
          return;
        }
      } catch {
        // Stack still booting; keep polling.
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  if (!stateWritten && !shuttingDown) {
    console.error("[live-stack] timed out waiting for health + bootstrap link.");
    child.kill("SIGKILL");
    process.exit(1);
  }
}
void waitForReady();

async function cleanupDataDir() {
  if (!keepData && !providedDataDir) {
    await rm(dataDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

let forceTimer = null;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.error(`[live-stack] received ${signal}; stopping dev_stack.py`);
  // SIGINT mirrors Ctrl+C in a terminal: dev_stack unwinds its context
  // managers (uvicorn stops, pgserver stops) instead of being orphaned.
  child.kill("SIGINT");
  forceTimer = setTimeout(() => child.kill("SIGTERM"), 10_000);
  setTimeout(() => child.kill("SIGKILL"), 20_000);
}
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));

child.on("error", async (error) => {
  console.error(`[live-stack] failed to spawn dev_stack.py: ${String(error)}`);
  await cleanupDataDir();
  process.exit(1);
});

child.on("exit", async (code, signal) => {
  if (forceTimer !== null) clearTimeout(forceTimer);
  await cleanupDataDir();
  if (shuttingDown) {
    process.exit(0);
  }
  console.error(
    `[live-stack] dev_stack.py exited unexpectedly (code=${String(code)}, signal=${String(signal)}). Last output:\n${outputTail.join("\n")}`,
  );
  process.exit(code ?? 1);
});
