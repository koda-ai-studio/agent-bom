/** Keep a bounded set of independent pages alive until every batch settles. */
export async function runBatches(items, visit) {
  const width = Math.ceil(items.length / 4);
  const work = [];
  for (let i = 0; i < items.length; i += width) {
    work.push(Promise.resolve().then(() => visit(items.slice(i, i + width))));
  }
  const results = await Promise.allSettled(work);
  const failed = results.find(result => result.status === "rejected");
  if (failed) throw failed.reason;
}

/** Coalesce only concurrent work. Coverage attribution belongs to each caller. */
export function sharePending() {
  const pending = new Map();
  return (key, load) => {
    if (!pending.has(key)) {
      pending.set(key, Promise.resolve().then(load).finally(() => pending.delete(key)));
    }
    return pending.get(key);
  };
}

/** Warm shared answers once. Query-specific drill-downs must follow the base pages. */
export async function recordPages(routes, deepLinks, record) {
  if (routes.includes("/")) await record(["/"]);
  await runBatches(routes.filter(route => route !== "/"), record);
  await record(deepLinks);
}
