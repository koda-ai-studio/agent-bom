import type { Page } from "@playwright/test";
import { describe, expect, it, vi } from "vitest";

import { retryTransientScreenshots } from "../e2e/helpers/transient-screenshot";

const TRANSIENT = new Error("page.screenshot: Protocol error (Page.captureScreenshot): Unable to capture screenshot");

function fakePage(...outcomes: Array<Error | Buffer>) {
  const screenshot = vi.fn(async () => {
    const next = outcomes.shift();
    if (next instanceof Error) throw next;
    return next ?? Buffer.from("");
  });
  const page = { screenshot, waitForTimeout: vi.fn(async () => undefined) } as unknown as Page;
  retryTransientScreenshots(page);
  return { page, screenshot };
}

describe("transient screenshot retry", () => {
  it("retries Chromium's transient capture error once", async () => {
    const { page, screenshot } = fakePage(TRANSIENT, Buffer.from("png"));
    await expect(page.screenshot({ fullPage: true })).resolves.toEqual(Buffer.from("png"));
    expect(screenshot).toHaveBeenCalledTimes(2);
    expect(screenshot).toHaveBeenLastCalledWith({ fullPage: true });
  });

  it("fails when the retry fails too", async () => {
    const { page, screenshot } = fakePage(TRANSIENT, TRANSIENT);
    await expect(page.screenshot()).rejects.toThrow(/Unable to capture screenshot/);
    expect(screenshot).toHaveBeenCalledTimes(2);
  });

  it("never retries any other screenshot error", async () => {
    const { page, screenshot } = fakePage(new Error("page.screenshot: Target page, context or browser has been closed"));
    await expect(page.screenshot()).rejects.toThrow(/has been closed/);
    expect(screenshot).toHaveBeenCalledTimes(1);
  });
});
