import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api, setUnauthorizedHandler } from "../api";
import ErrorBoundary from "../components/ErrorBoundary";
import { D } from "../i18n";

const reply = (status: number) =>
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail: "nope" }), { status, headers: { "content-type": "application/json" } })));

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); setUnauthorizedHandler(() => {}); });

describe("api errors", () => {
  it("reports an expired session on 401", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    reply(401);
    await expect(api("/api/dashboard")).rejects.toMatchObject({ status: 401 });
    expect(handler).toHaveBeenCalledOnce();
  });

  it("does not treat a 500 or a wrong password as an expired session", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    reply(500);
    await expect(api("/api/dashboard")).rejects.toMatchObject({ status: 500, message: "nope" });
    reply(401);
    await expect(api("/api/auth/login", { json: {} })).rejects.toMatchObject({ status: 401 });
    expect(handler).not.toHaveBeenCalled();
  });
});

it("shows a fallback when a page crashes", () => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  const Boom = () => { throw new Error("boom"); };
  render(<ErrorBoundary resetKey="/" title="Screen failed" retry="Try again"><Boom /></ErrorBoundary>);
  expect(screen.getByRole("alert")).toHaveTextContent("Screen failed");
});

it("has English and Tamil text for every key", () => {
  for (const [key, v] of Object.entries(D)) {
    expect(v.en, key).toBeTruthy();
    expect(v.ta, key).toBeTruthy();
  }
});
