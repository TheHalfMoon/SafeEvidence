// Deterministic concurrency tests for request lanes: each reply is resolved by hand, in a chosen order.

import assert from "node:assert/strict";
import test from "node:test";
import { RequestLane, runLatest } from "./request-lane.ts";

type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void };
function deferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function lane() {
  const changes: boolean[] = [];
  const l = new RequestLane((p) => changes.push(p));
  return { l, changes };
}

test("a pending request in one lane never leaves another lane's button disabled", async () => {
  const ask = lane();
  const bilingual = lane();
  const askReply = deferred<string>();
  const biReply = deferred<string>();
  const results: string[] = [];

  const askRun = runLatest(ask.l, () => askReply.promise, (v) => results.push(v), () => {});
  const biRun = runLatest(bilingual.l, () => biReply.promise, (v) => results.push(v), () => {});
  assert.equal(ask.l.pending, true);
  assert.equal(bilingual.l.pending, true);

  askReply.resolve("ask");
  await askRun;
  assert.equal(ask.l.pending, false, "the Ask button is enabled again although the other lane is busy");
  assert.equal(bilingual.l.pending, true);

  biReply.resolve("bilingual");
  await biRun;
  assert.equal(bilingual.l.pending, false);
  assert.deepEqual(results, ["ask", "bilingual"]);
});

test("rapid consecutive submissions apply only the newest reply, whatever order replies arrive in", async () => {
  const { l, changes } = lane();
  const first = deferred<string>();
  const second = deferred<string>();
  const applied: string[] = [];

  const run1 = runLatest(l, () => first.promise, (v) => applied.push(v), () => {});
  const run2 = runLatest(l, () => second.promise, (v) => applied.push(v), () => {});

  second.resolve("second");
  await run2;
  assert.equal(l.pending, false);
  first.resolve("first (stale)");
  await run1;
  assert.deepEqual(applied, ["second"]);
  assert.equal(l.pending, false, "a stale reply cannot set the lane back to pending");
  assert.deepEqual(changes, [true, false]);
});

test("a stale reply arriving first does not clear the newer request's pending state", async () => {
  const { l } = lane();
  const first = deferred<string>();
  const second = deferred<string>();
  const run1 = runLatest(l, () => first.promise, () => {}, () => {});
  const run2 = runLatest(l, () => second.promise, () => {}, () => {});
  first.resolve("stale");
  await run1;
  assert.equal(l.pending, true, "the newer request is still in flight");
  second.resolve("current");
  await run2;
  assert.equal(l.pending, false);
});

test("a failed request clears its own pending state and reports only if still current", async () => {
  const { l } = lane();
  const errors: unknown[] = [];
  const reply = deferred<string>();
  const run = runLatest(l, () => reply.promise, () => {}, (e) => errors.push(e));
  reply.reject(new Error("tool failure"));
  await run;
  assert.equal(l.pending, false);
  assert.equal(errors.length, 1);

  const staleReply = deferred<string>();
  const staleRun = runLatest(l, () => staleReply.promise, () => {}, (e) => errors.push(e));
  const fresh = deferred<string>();
  const freshRun = runLatest(l, () => fresh.promise, () => {}, (e) => errors.push(e));
  staleReply.reject(new Error("stale failure"));
  await staleRun;
  assert.equal(errors.length, 1, "a stale failure is not shown over the newer request");
  fresh.resolve("ok");
  await freshRun;
  assert.equal(l.pending, false);
});

test("a task that throws synchronously still settles the lane", async () => {
  const { l } = lane();
  const errors: unknown[] = [];
  await runLatest(l, () => {
    throw new Error("sync");
  }, () => {}, (e) => errors.push(e));
  assert.equal(l.pending, false);
  assert.equal(errors.length, 1);
});

test("invalidating a lane cancels the request in flight and drops its late reply", async () => {
  const { l } = lane();
  const applied: string[] = [];
  const reply = deferred<string>();
  const run = runLatest(l, () => reply.promise, (v) => applied.push(v), () => {});
  l.invalidate();
  assert.equal(l.pending, false, "a superseded lane is enabled immediately");
  reply.resolve("late");
  await run;
  assert.deepEqual(applied, []);
  assert.equal(l.pending, false);
});

test("after dispose (component unmount) no result, error or pending change is reported", async () => {
  const { l, changes } = lane();
  const applied: string[] = [];
  const reply = deferred<string>();
  const run = runLatest(l, () => reply.promise, (v) => applied.push(v), (e) => applied.push(String(e)));
  l.dispose();
  reply.resolve("after unmount");
  await run;
  assert.deepEqual(applied, []);
  assert.deepEqual(changes, [true], "no state update is attempted after unmount");
  assert.equal(l.isCurrent(1), false);
});
