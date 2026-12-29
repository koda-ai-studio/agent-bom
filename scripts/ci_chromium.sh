#!/usr/bin/env bash
# Source from ui/ under errexit. Only provision OS dependencies if the
# headless browser cannot start on the runner image.
npx playwright install chromium --only-shell
probe_chromium() {
  node -e 'require("playwright").chromium.launch().then(browser => browser.close())'
}
if ! probe_chromium; then
  npx playwright install --with-deps chromium --only-shell
  probe_chromium
fi
