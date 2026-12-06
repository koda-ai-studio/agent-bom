import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthGate } from "@/components/auth-gate";
import { AuthProvider } from "@/components/auth-provider";
import { clearSessionApiKey } from "@/lib/auth";
import { notifySessionExpired, SESSION_EXPIRED_EVENT } from "@/lib/session-expiry";

const mockReplace = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: mockReplace, push: vi.fn() }),
  usePathname: () => "/security-graph",
  useSearchParams: () => new URLSearchParams(),
}));

const originalFetch = global.fetch;
afterEach(() => {
  global.fetch = originalFetch;
  clearSessionApiKey();
  mockReplace.mockReset();
  vi.restoreAllMocks();
});

const signedIn = { authenticated: true, auth_required: true, configured_modes: ["api_key"], recommended_ui_mode: "api_key", auth_method: "api_key",
  subject: "key", role: "analyst", tenant_id: "default", role_summary: null, memberships: [], request_id: null, trace_id: null, span_id: null };

describe("a session that lapses while the page is open", () => {
  it("is reported for data requests, never for the session probe itself", () => {
    const heard = vi.fn();
    window.addEventListener(SESSION_EXPIRED_EVENT, heard);
    notifySessionExpired("http://127.0.0.1:8422/v1/graph/scope-findings?scan=s");
    notifySessionExpired("http://127.0.0.1:8422/v1/auth/me");
    notifySessionExpired(undefined);
    window.removeEventListener(SESSION_EXPIRED_EVENT, heard);
    expect(heard).toHaveBeenCalledTimes(1);
  });

  it("re-checks the session once and shows sign-in instead of failing panel by panel", async () => {
    let expired = false;
    const fetchMock = vi.fn(async () => expired
      ? { ok: false, status: 401, statusText: "Unauthorized", url: "http://localhost/v1/auth/me", headers: new Headers(), json: () => Promise.resolve({ detail: "Unauthorized" }) }
      : { ok: true, status: 200, statusText: "OK", url: "http://localhost/v1/auth/me", headers: new Headers(), json: () => Promise.resolve(signedIn) });
    global.fetch = fetchMock as unknown as typeof fetch;
    render(<AuthProvider><AuthGate><div>graph surface</div></AuthGate></AuthProvider>);
    await waitFor(() => expect(screen.getByText("graph surface")).toBeInTheDocument());
    const probes = fetchMock.mock.calls.length;
    expired = true;
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
    window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
    await waitFor(() => expect(mockReplace).toHaveBeenCalledWith(expect.stringContaining("/login")));
    // The second report inside the re-check window does not probe again.
    expect(fetchMock.mock.calls.length - probes).toBeLessThanOrEqual(2);
  });
});
