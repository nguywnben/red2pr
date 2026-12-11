import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import React from "react";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  listWorkspaceNotifications: vi.fn(),
  listNotificationDestinations: vi.fn(),
  listNotificationDeliveries: vi.fn(),
  getNotificationPreferences: vi.fn(),
  updateWorkspaceNotificationReadState: vi.fn(),
  patchNotificationPreferences: vi.fn(),
  createNotificationDestination: vi.fn(),
  testNotificationDestination: vi.fn(),
  updateNotificationCredential: vi.fn(),
  rotateWebhookSigningKey: vi.fn(),
  deleteNotificationDestination: vi.fn(),
  listSetupConsents: vi.fn(),
  grantSetupConsent: vi.fn(),
}));

vi.mock("../../../shared/api", () => ({
  useRed2PrApi: () => api,
  invalidateWorkspaceQueries: vi.fn(async () => undefined),
}));

import { NotificationsPage } from "../NotificationsPage";

const workspace = { id: "ws-1", slug: "acme", name: "Acme", version: 1 } as never;
const me = {
  user: { id: "user-owner" },
  is_instance_owner: true,
  memberships: [{ workspace_id: "ws-1", role: "admin" }],
} as never;
const nonOwnerMe = {
  user: { id: "user-admin" },
  is_instance_owner: false,
  memberships: [{ workspace_id: "ws-1", role: "admin" }],
} as never;
const notification = {
  id: "notice-1",
  event_id: "event-1",
  event_type: "repair.blocked",
  title: "Repair blocked",
  body: "Verification needs review.",
  severity: "warning",
  deep_link: "/w/acme/repairs/repair-1",
  is_security: false,
  read_at: null,
  created_at: "2026-10-30T12:00:00Z",
};
const page = (items: unknown[]) => ({ data: { items, next_cursor: null, snapshot_at: "2026-10-30T12:00:00Z" }, correlationId: "corr-u21" });

function renderPage(meOverride: unknown = me) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const result = render(<QueryClientProvider client={queryClient}><MemoryRouter><NotificationsPage workspace={workspace} me={meOverride as never} /></MemoryRouter></QueryClientProvider>);
  return { ...result, queryClient };
}

describe("U21 notifications UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listWorkspaceNotifications.mockResolvedValue(page([notification]));
    api.listNotificationDestinations.mockResolvedValue(page([]));
    api.listNotificationDeliveries.mockResolvedValue(page([]));
    api.getNotificationPreferences.mockResolvedValue({ data: { workspace_id: "ws-1", event_types: [], min_severity: "info", quiet_hours: null, timezone: "UTC", version: 1 }, correlationId: "corr-u21" });
    api.updateWorkspaceNotificationReadState.mockResolvedValue({ data: { ...notification, read_at: "2026-10-30T12:01:00Z" }, correlationId: "corr-u21" });
    api.patchNotificationPreferences.mockResolvedValue({ data: { workspace_id: "ws-1", event_types: [], min_severity: "warning", quiet_hours: null, timezone: "UTC", version: 2 }, correlationId: "corr-u21" });
    api.createNotificationDestination.mockResolvedValue({ data: {}, correlationId: "corr-u21" });
    api.listSetupConsents.mockResolvedValue({ data: { items: [{ id: "0196ed14-0000-7000-8000-000000000501", purpose: "notification", destination: "https://hooks.example.invalid/red2pr", data_classes: ["workspace_internal"], scope: "workspace", workspace_id: "ws-1", repository_id: null, status: "active", revoked_at: null }], next_cursor: null, snapshot_at: "2026-10-30T12:00:00Z" }, correlationId: "corr-u21" });
    api.grantSetupConsent.mockResolvedValue({ data: { id: "0196ed14-0000-7000-8000-000000000501" }, correlationId: "corr-u21" });
    api.updateNotificationCredential.mockResolvedValue({ correlationId: "corr-u23" });
    api.rotateWebhookSigningKey.mockResolvedValue({ data: { key_id: "whk-key-1", secret: "S".repeat(43), overlap_hours: 48 }, correlationId: "corr-u23" });
  });

  it("shows a scoped inbox item and marks it read", async () => {
    const user = userEvent.setup();
    renderPage();
    expect(await screen.findByText("Repair blocked")).toBeTruthy();
    await user.click(screen.getByRole("link", { name: "Open related item" }));
    await user.click(screen.getByRole("button", { name: "Mark read" }));
    await waitFor(() => expect(api.updateWorkspaceNotificationReadState).toHaveBeenCalledWith("acme", "notice-1", { read: true }));
    expect(await screen.findByText("Inbox state updated.")).toHaveAttribute("role", "status");
  });

  it("saves quiet-hours preferences and describes credential verification", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Repair blocked");
    await user.click(screen.getByLabelText("Quiet hours"));
    await user.clear(screen.getByLabelText("IANA timezone"));
    await user.type(screen.getByLabelText("IANA timezone"), "Asia/Ho_Chi_Minh");
    await user.click(screen.getByRole("button", { name: "Save preferences" }));
    await waitFor(() => expect(api.patchNotificationPreferences).toHaveBeenCalledWith({
      workspace_id: "ws-1", event_types: [], min_severity: "info", timezone: "Asia/Ho_Chi_Minh", quiet_hours: { start_hhmm: "22:00", end_hhmm: "07:00" },
    }));
    expect(screen.getByText(/credentials stay encrypted and are never returned/i)).toBeTruthy();
  });

  it("creates only a consent-bound destination with an idempotency key", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByText("Repair blocked");
    await user.selectOptions(screen.getByLabelText("Channel"), "webhook");
    await user.type(screen.getByLabelText("Destination address"), "https://hooks.example.invalid/red2pr");
    await user.selectOptions(screen.getByLabelText("Active notification consent"), "0196ed14-0000-7000-8000-000000000501");
    await user.click(screen.getByRole("button", { name: "Save destination" }));
    await waitFor(() => expect(api.createNotificationDestination).toHaveBeenCalledTimes(1));
    const [ws, body, options] = api.createNotificationDestination.mock.calls[0] as [string, Record<string, unknown>, { idempotencyKey: string }];
    expect(ws).toBe("acme");
    expect(body).toMatchObject({ channel: "webhook", scope: "workspace", address: "https://hooks.example.invalid/red2pr", consent_id: "0196ed14-0000-7000-8000-000000000501", secret_ref: null });
    expect(options.idempotencyKey).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  });

  it("stores channel credentials write-only and verifies webhook keys are shown once", async () => {
    const user = userEvent.setup();
    api.listNotificationDestinations.mockResolvedValue(page([{
      id: "destination-webhook",
      workspace_id: "ws-1",
      channel: "webhook",
      scope: "workspace",
      address: "hidden",
      status: "not_configured",
      secret_presence: { configured: false, secret_version: null },
      version: 1,
    }, {
      id: "destination-email",
      workspace_id: "ws-1",
      channel: "email",
      scope: "workspace",
      address: "hidden",
      status: "not_configured",
      secret_presence: { configured: false, secret_version: null },
      version: 1,
    }]));
    renderPage();
    const credentialField = await screen.findByLabelText("Encrypted email credential/configuration");
    fireEvent.change(credentialField, { target: { value: '{"host":"smtp.example.test","port":587,"sender":"alerts@example.test","tls_mode":"starttls"}' } });
    await user.click(screen.getByRole("button", { name: "Save encrypted credential" }));
    await waitFor(() => expect(api.updateNotificationCredential).toHaveBeenCalledWith(
      "acme",
      "destination-email",
      { secret_value: '{"host":"smtp.example.test","port":587,"sender":"alerts@example.test","tls_mode":"starttls"}' },
    ));
    await screen.findByText("webhook · workspace");
    await user.click(screen.getByRole("button", { name: "Rotate signing key" }));
    await user.click(within(screen.getByRole("alertdialog", { name: "Rotate this signing key?" })).getByRole("button", { name: "Rotate key" }));
    expect(await screen.findByLabelText("Signing secret")).toHaveValue("S".repeat(43));
    expect(api.rotateWebhookSigningKey).toHaveBeenCalledWith("acme", "destination-webhook");
    await user.click(screen.getByRole("button", { name: "I copied the key" }));
    expect(screen.queryByLabelText("Signing secret")).toBeNull();
  });

  it("allows test sends on degraded destinations and surfaces the receipt", async () => {
    const user = userEvent.setup();
    api.listNotificationDestinations.mockResolvedValue(page([{
      id: "destination-degraded",
      workspace_id: "ws-1",
      channel: "email",
      scope: "workspace",
      consent_id: "0196ed14-0000-7000-8000-000000000501",
      status: "degraded",
      secret_presence: { configured: true, secret_version: 1 },
      version: 2,
    }]));
    api.testNotificationDestination.mockResolvedValue({
      data: { destination_id: "destination-degraded", destination_status: "degraded", state: "degraded", tested_at: "2026-10-30T12:00:00Z" },
      correlationId: "corr-u21",
    });
    renderPage();
    const testButton = await screen.findByRole("button", { name: "Send test notification" });
    expect(testButton).not.toBeDisabled();
    await user.click(testButton);
    await user.click(within(screen.getByRole("alertdialog", { name: "Send a test notification?" })).getByRole("button", { name: "Send test" }));
    expect(await screen.findByText(/Test send did not confirm delivery \(destination degraded\)/)).toBeTruthy();
    expect(api.testNotificationDestination).toHaveBeenCalledWith("acme", "destination-degraded", { confirmed: true });
  });

  it("non-owner workspace admin never calls setup consents and binds an owner-issued consent ID manually", async () => {
    const user = userEvent.setup();
    renderPage(nonOwnerMe);
    await screen.findByText("Repair blocked");
    await waitFor(() => expect(screen.getByText(/Only an instance owner can mint new outbound consents/)).toBeTruthy());
    expect(api.listSetupConsents).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Grant consent for entered address" })).toBeNull();
    expect(screen.queryByText("Consent list unavailable; destinations cannot be saved until consents load.")).toBeNull();
    await user.type(screen.getByLabelText("Destination address"), "https://hooks.example.invalid/red2pr");
    await user.type(screen.getByLabelText("Active notification consent"), "0196ed14-0000-7000-8000-000000000501");
    await user.click(screen.getByRole("button", { name: "Save destination" }));
    await waitFor(() => expect(api.createNotificationDestination).toHaveBeenCalledTimes(1));
    const [, body] = api.createNotificationDestination.mock.calls[0] as [string, Record<string, unknown>, unknown];
    expect(body.consent_id).toBe("0196ed14-0000-7000-8000-000000000501");
  });

  it("shows telegram credential replacement and grants consent for a replacement address (owner)", async () => {
    const user = userEvent.setup();
    api.listNotificationDestinations.mockResolvedValue(page([{
      id: "destination-telegram",
      workspace_id: "ws-1",
      channel: "telegram",
      scope: "workspace",
      address: "hidden",
      consent_id: "0196ed14-0000-7000-8000-000000000501",
      status: "not_configured",
      secret_presence: { configured: false, secret_version: null },
      version: 1,
    }]));
    renderPage();
    expect(await screen.findByLabelText("Encrypted telegram credential/configuration")).toBeTruthy();
    expect(screen.getByText(/Enter the Telegram bot token for this destination/)).toBeTruthy();
    expect(screen.getByText(/instance Telegram bot sends to the numeric chat ID/)).toBeTruthy();
    expect(screen.queryByText(/HTTPS incoming webhook URL/)).toBeNull();
    await user.type(screen.getByLabelText("Replace address"), "https://hooks.example.invalid/new");
    const grantButtons = screen.getAllByRole("button", { name: "Grant consent for entered address" });
    await user.click(grantButtons[0] as HTMLElement);
    await waitFor(() => expect(api.grantSetupConsent).toHaveBeenCalled());
    const [body] = api.grantSetupConsent.mock.calls[0] as [Record<string, unknown>, unknown];
    expect(body.destination).toBe("https://hooks.example.invalid/new");
  });

  it("keeps the incoming webhook URL hint for slack destinations", async () => {
    api.listNotificationDestinations.mockResolvedValue(page([{
      id: "destination-slack",
      workspace_id: "ws-1",
      channel: "slack",
      scope: "workspace",
      address: "hidden",
      consent_id: "0196ed14-0000-7000-8000-000000000501",
      status: "not_configured",
      secret_presence: { configured: false, secret_version: null },
      version: 1,
    }]));
    renderPage();
    expect(await screen.findByLabelText("Encrypted slack credential/configuration")).toBeTruthy();
    expect(screen.getByText(/Enter the HTTPS incoming webhook URL\. The value is write-only and encrypted\./)).toBeTruthy();
    expect(screen.queryByText(/Telegram bot token/)).toBeNull();
  });

  it("preserves unsaved preference edits on a same-version refetch and resets only on version change", async () => {
    const user = userEvent.setup();
    const { queryClient } = renderPage();
    await screen.findByText("Repair blocked");
    const timezone = screen.getByLabelText("IANA timezone") as HTMLInputElement;
    await user.clear(timezone);
    await user.type(timezone, "Asia/Ho_Chi_Minh");
    const callsBefore = api.getNotificationPreferences.mock.calls.length;
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["workspace", "acme", "notification-preferences"] });
    });
    await waitFor(() => expect(api.getNotificationPreferences.mock.calls.length).toBeGreaterThan(callsBefore));
    expect(screen.getByLabelText("IANA timezone")).toHaveValue("Asia/Ho_Chi_Minh");
    api.getNotificationPreferences.mockResolvedValue({ data: { workspace_id: "ws-1", event_types: [], min_severity: "warning", quiet_hours: null, timezone: "Europe/Berlin", version: 2 }, correlationId: "corr-u21" });
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["workspace", "acme", "notification-preferences"] });
    });
    await waitFor(() => expect(screen.getByLabelText("IANA timezone")).toHaveValue("Europe/Berlin"));
  });

  it("has no axe accessibility violations in the ready state", async () => {
    const { container } = renderPage();
    await screen.findByText("Repair blocked");
    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
