import assert from "node:assert/strict";
import { test } from "node:test";
import { createPollTracker } from "@/data/polling";

const fields = ["overview", "settings", "lists", "devices", "rules"] as const;

test("overview-only updates leave other failures in place and retry only the missing reads", () => {
  const polls = createPollTracker();
  assert.deepEqual(fields.filter(polls.shouldPoll), ["overview"]);
  polls.record("devices", "Devices unavailable", 1);
  polls.record("rules", "Rules unavailable", 1);
  const failed = polls.failures;

  // A light refetch after a successful pause, then a poll with the same failures.
  polls.record("overview", null, 2);
  polls.record("devices", "Devices unavailable", 3);
  assert.equal(polls.failures, failed);
  assert.equal(polls.lastUpdatedAt(), null);
  assert.deepEqual(fields.filter(polls.shouldPoll), ["overview", "devices", "rules"]);

  polls.record("devices", null, 4);
  assert.deepEqual(polls.failures, { rules: "Rules unavailable" });
  assert.deepEqual(fields.filter(polls.shouldPoll), ["overview", "rules"]);
  polls.record("rules", null, 5);
  assert.deepEqual(polls.failures, {});
  assert.deepEqual(fields.filter(polls.shouldPoll), ["overview"]);
});

test("the stale timestamp follows the oldest affected field, even when other reads succeed", () => {
  const polls = createPollTracker();
  polls.record("devices", null, 1);
  polls.record("overview", null, 2);
  polls.record("devices", "Unavailable", 3);
  polls.record("overview", null, 4);
  assert.equal(polls.lastUpdatedAt(), 1);
  polls.record("overview", "Unavailable", 5);
  assert.equal(polls.lastUpdatedAt(), 1);
  polls.record("devices", null, 6);
  assert.equal(polls.lastUpdatedAt(), 4);
  polls.record("overview", null, 7);
  const healthy = polls.failures;
  polls.record("overview", null, 8);
  assert.equal(polls.lastUpdatedAt(), 8);
  assert.equal(polls.failures, healthy);
});
