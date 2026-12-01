import type { Page } from "@playwright/test";

const TRANSIENT_CAPTURE_ERROR = /Page\.captureScreenshot\): Unable to capture screenshot/;

/**
 * Chromium intermittently fails `Page.captureScreenshot` on a loaded CI runner. The capture is
 * evidence for a reviewer, not an assertion, so it gets one more attempt after a short pause;
 * every other screenshot error still fails the test.
 */
export function retryTransientScreenshots(page: Page): void {
  const capture = page.screenshot.bind(page);
  page.screenshot = (async (options?: Parameters<Page["screenshot"]>[0]) => {
    try {
      return await capture(options);
    } catch (error) {
      if (!TRANSIENT_CAPTURE_ERROR.test(String(error))) throw error;
      await page.waitForTimeout(250);
      return capture(options);
    }
  }) as Page["screenshot"];
}
