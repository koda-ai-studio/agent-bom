// Playwright's per-test deadline cannot stop a stalled coordinator or web server.
// Run from ui/ on Linux. Keep the 20-minute job timeout as the outer limit.
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

// A synchronous, append-only progress log survives a subsequent reporter hang.
// Never put test output or customer data in the log.
class ShardProgress {
  record(event) {
    fs.appendFileSync(process.env.SHARD_PROGRESS_FILE, event + "\n");
  }
  onBegin() { this.record("start"); }
  onEnd(result) { this.record(result.status === "passed" ? "complete" : "failure"); }
  onError() { this.record("failure"); }
  onTestEnd(test, result) {
    this.record(result.status === test.expectedStatus || result.status === "skipped" ? "done" : "failure");
  }
  printsToStdio() { return false; }
}

function attempt(command, file, { startupMs, idleMs, pollMs }, index) {
  return new Promise((resolve, reject) => {
    const [executable, ...args] = command;
    const child = spawn(executable, args, {
      stdio: "inherit", detached: true,
      // Playwright can start a detached web server. Never attach to a stale one.
      env: { ...process.env, SHARD_PROGRESS_FILE: file,
        PLAYWRIGHT_PORT: String(Number(process.env.PLAYWRIGHT_PORT || 3001) + index) },
    });
    let expired = false;
    let cancelled = false;
    const stop = () => {
      if (!child.pid) return;
      try { process.kill(-child.pid, "SIGKILL"); }
      catch (error) { if (error.code !== "ESRCH") throw error; }
    };
    const cancel = () => { cancelled = true; stop(); };
    process.once("SIGINT", cancel);
    process.once("SIGTERM", cancel);
    // Only appended events count as progress. Filesystem timestamps and
    // wall-clock adjustments must not determine a reporter's idle time.
    let bytes = 0;
    let lastProgress = performance.now();
    const timer = setInterval(() => {
      // A coordinator can stall before onBegin, leaving an empty journal.
      // Give startup its own deadline without shortening any running test.
      const { size } = fs.statSync(file);
      const now = performance.now();
      if (size > bytes) {
        bytes = size;
        lastProgress = now;
      }
      if (now - lastProgress < (bytes ? idleMs : startupMs)) return;
      expired = true;
      clearInterval(timer);
      stop();
    }, pollMs);
    child.once("error", reject);
    child.once("close", code => {
      clearInterval(timer);
      process.off("SIGINT", cancel);
      process.off("SIGTERM", cancel);
      const log = fs.readFileSync(file, "utf8");
      const failed = log.includes("failure");
      if (cancelled) return resolve({ status: 1 });
      if (expired) {
        const startup = log.length === 0;
        const retry = !failed && (startup || log.includes("start"));
        return resolve({ status: 124, retry, phase: startup ? "startup" : "execution" });
      }
      if (code !== 0) return resolve({ status: code ?? 1 });
      resolve({ status: failed || !log.includes("complete") ? 1 : 0 });
    });
  });
}

async function runShard(command, { idleMs = 180000, startupMs = Math.min(30000, idleMs), pollMs = 1000 } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ui-shard-"));
  try {
    for (let index = 0; index < 2; index++) {
      const file = path.join(dir, String(index));
      fs.writeFileSync(file, "");
      const result = await attempt(command(index), file, { startupMs, idleMs, pollMs }, index);
      if (result.status === 124) console.warn(`::warning::UI shard attempt ${index + 1} timed out during ${result.phase}.`);
      if (!result.retry || index === 1) return result.status;
      console.warn(`::warning::No browser progress. Starting the entire shard once more on an isolated port.`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// Paint budgets have their own single-worker invocation in the workflow.
function browserWorkers(cores) {
  return Math.min(4, cores);
}

module.exports = ShardProgress;
module.exports.browserWorkers = browserWorkers;
module.exports.runShard = runShard;
if (require.main === module) {
  const locations = process.argv.slice(2);
  if (!locations.length) throw new Error("Empty UI shard");
  runShard(index => [
    "npm", "run", "test:e2e", "--", "--fully-parallel", `--workers=${browserWorkers(require("node:os").availableParallelism())}`,
    "--reporter=dot,github,../scripts/ui-shard-watchdog.cjs",
    "--output=test-results/attempt-" + (index + 1), ...locations,
  ]).then(status => { process.exitCode = status; });
}
