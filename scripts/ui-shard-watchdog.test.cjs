const assert = require("node:assert/strict");
const { test } = require("node:test");
const { runShard } = require("./ui-shard-watchdog.cjs");

// Use a real child process and the actual reporter. No browser or network needed.
const program = `
const Reporter = require(process.argv[1]);
const report = new Reporter();
const mode = process.argv[2];
if (mode === "missing") process.exit(0);
if (mode === "startup-error") report.onError();
if (!mode.startsWith("start")) report.onBegin();
if (mode === "pass") report.onEnd({status: "passed"});
if (mode === "fail") process.exit(7);
if (mode === "signal") process.kill(process.pid, "SIGTERM");
if (mode === "failed-test") report.onTestEnd({expectedStatus: "passed"}, {status: "failed"});
if (mode === "error") report.onError();
if (mode === "progress" || mode === "stale-clock") {
  let n = 0;
  const timer = setInterval(() => {
    report.onTestEnd({expectedStatus: "passed"}, {status: "passed"});
    if (mode === "stale-clock") require("node:fs").utimesSync(process.env.SHARD_PROGRESS_FILE, 1, 1);
    if (++n === 6) { report.onEnd({status: "passed"}); clearInterval(timer); }
  }, 100);
} else if (mode !== "pass") setInterval(() => {}, 1000);
`;

async function verify(modes, status) {
  const attempts = [];
  const result = await runShard(() => {
    const mode = modes[attempts.length];
    attempts.push(mode);
    return [process.execPath, "-e", program, require.resolve("./ui-shard-watchdog.cjs"), mode];
  }, { idleMs: 450, pollMs: 25 });
  assert.deepEqual(attempts, modes);
  assert.equal(result, status);
}

test("a coordinator stuck before onBegin must start the full suite", () => verify(["starting", "pass"], 0));
test("two startup stalls still fail", () => verify(["starting", "starting"], 124));
test("a test failure after startup recovery cannot pass", () => verify(["starting", "failed-test"], 124));
test("progress resets the deadline", () => verify(["progress"], 0));
test("progress survives stale filesystem timestamps", () => verify(["stale-clock"], 0));
test("replays a silent shard once", () => verify(["stall", "pass"], 0));
test("a second stall fails", () => verify(["stall", "stall"], 124));
test("a failed retry fails", () => verify(["stall", "fail"], 7));
test("a normal nonzero exit is final", () => verify(["fail"], 7));
test("missing completion cannot pass", () => verify(["missing"], 1));
test("a signal is final", () => verify(["signal"], 1));
for (const mode of ["failed-test", "error", "startup-error"]) {
  test(`a recorded ${mode} followed by a hang cannot turn green`, () => verify([mode], 124));
}

test("non-paint shards fit the available cores up to four workers", () => {
  const { browserWorkers } = require("./ui-shard-watchdog.cjs");
  assert.deepEqual([1, 2, 4, 16].map(browserWorkers), [1, 2, 4, 4]);
});
