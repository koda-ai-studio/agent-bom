import { test as base } from "@playwright/test";

import { retryTransientScreenshots } from "./transient-screenshot";

export const test = base.extend({
  page: async ({ page }, provide) => {
    retryTransientScreenshots(page);
    await provide(page);
  },
});
