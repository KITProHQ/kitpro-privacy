import { describe, it, expect, vi, afterEach } from "vitest";
import { api, setCsrf } from "./api";

describe("API client", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    setCsrf("");
  });
  it("sends the CSRF token on mutations and surfaces server errors", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true }) })
      .mockResolvedValueOnce({
        ok: false,
        status: 409,
        json: async () => ({ detail: "Duplicate request" }),
      });
    vi.stubGlobal("fetch", fetchMock);
    setCsrf("synthetic-token");
    expect(await api("/requests", "POST", { profile_id: 1 })).toEqual({
      ok: true,
    });
    expect(fetchMock.mock.calls[0][1].headers["X-CSRF-Token"]).toBe(
      "synthetic-token",
    );
    await expect(api("/requests", "POST", { profile_id: 1 })).rejects.toThrow(
      "Duplicate request",
    );
  });

  it("omits CSRF header when unset and falls back on non-JSON error", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => [] })
      .mockResolvedValueOnce({
        ok: false,
        status: 502,
        json: async () => {
          throw new Error("not json");
        },
      });
    vi.stubGlobal("fetch", fetchMock);
    expect(await api("/brokers")).toEqual([]);
    expect(fetchMock.mock.calls[0][1].headers["X-CSRF-Token"]).toBeUndefined();
    await expect(api("/inbox/import", "POST")).rejects.toThrow(
      "Request failed (502)",
    );
  });
});
