import { describe, expect, it } from "vitest";
import { healthFromStatuses } from "../IntegrationsPage";

describe("IntegrationsPage provider health derivation", () => {
  it("prefers a ready connection over revoked or degraded ones", () => {
    expect(healthFromStatuses(["revoked", "ready"]).label).toBe("Connected");
    expect(healthFromStatuses(["ready", "degraded"]).label).toBe("Connected");
    expect(healthFromStatuses(["unsupported", "ready"]).label).toBe("Connected");
  });

  it("shows attention needed when nothing is ready but a connection is degraded or unsupported", () => {
    expect(healthFromStatuses(["degraded"]).label).toBe("Attention needed");
    expect(healthFromStatuses(["revoked", "unsupported"]).label).toBe("Attention needed");
  });

  it("distinguishes checking, revoked-only, not-configured, and empty states", () => {
    expect(healthFromStatuses(["checking"]).label).toBe("Checking");
    expect(healthFromStatuses(["revoked"]).label).toBe("Connection revoked");
    expect(healthFromStatuses(["not_configured"]).label).toBe("Not configured");
    expect(healthFromStatuses([]).label).toBe("Not connected");
  });
});
