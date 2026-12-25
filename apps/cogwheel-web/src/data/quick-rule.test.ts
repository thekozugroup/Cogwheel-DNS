import assert from "node:assert/strict";
import { test } from "node:test";
import type { Rule, RuleInput } from "@/lib/api";
import { saveQuickRule } from "@/data/quick-rule";

const domain = "ads.example.com";
const phone = { id: "phone", name: "Phone" };
const household: Rule = { domain, id: 1, created_at: 10, action: "block", device_id: null, device_name: null };
const device: Rule = { ...household, id: 2, device_id: phone.id, device_name: phone.name };

/** Match the API's upsert semantics. A changed rule keeps its id and timestamp. */
function fixture(...rules: Rule[]) {
  const writes: (RuleInput | number)[] = [];
  const messages: string[] = [];
  let undo: (() => Promise<unknown>) | undefined;
  const actions: Parameters<typeof saveQuickRule>[0] = {
    notify: {
      error: (title) => messages.push(title),
      info: (title) => messages.push(title),
    },
    api: {
      rules: async () => rules,
      createRule: async (input) => {
        writes.push(input);
        const index = rules.findIndex((r) => r.domain === input.domain && r.device_id === (input.device_id ?? null));
        const saved = { ...(rules[index] ?? { ...household, id: 3 }), ...input };
        rules[index === -1 ? rules.length : index] = saved;
        return saved;
      },
      deleteRule: async (id) => {
        writes.push(id);
        return { deleted: true };
      },
    },
    mutate: async (options) => {
      const result = await options.action();
      const restore = options.undo;
      if (restore) undo = () => restore(result);
      return result;
    },
  };
  return { actions, writes, messages, rules, get undo() { return undo; } };
}

test("Undo restores a changed household rule without touching the device rule for the same domain", async () => {
  const f = fixture(device, household);
  await saveQuickRule(f.actions, "Ads.Example.com.", "allow", "household");
  assert.ok(f.undo);
  await f.undo();
  assert.deepEqual(f.writes, [{ domain, action: "allow" }, { domain, action: "block" }]);
});

test("device changes and their restores stay scoped, while a new rule is deleted by id", async () => {
  const f = fixture(household, device);
  await saveQuickRule(f.actions, domain, "allow", phone);
  assert.ok(f.undo);
  await f.undo();
  assert.deepEqual(f.writes, ["allow", "block"].map((action) => ({ domain, action, device_id: phone.id })));
  const fresh = fixture(device);
  await saveQuickRule(fresh.actions, domain, "allow", "household");
  assert.ok(fresh.undo);
  await fresh.undo();
  assert.deepEqual(fresh.writes, [{ domain, action: "allow" }, 3]);
});

test("unchanged rules, unavailable devices and failed checks never write or offer Undo", async () => {
  const f = fixture(household);
  await saveQuickRule(f.actions, domain, "block", "household");
  await saveQuickRule(f.actions, domain, "allow", undefined);
  await saveQuickRule(f.actions, domain, "allow", { ...phone, id: " " });
  f.actions.api.rules = async () => { throw new Error("Offline"); };
  await saveQuickRule(f.actions, domain, "allow", "household");
  assert.deepEqual(f.messages, ["Already a rule", ...Array(3).fill("Could not save the rule")]);
  assert.deepEqual(f.writes, []);
  assert.equal(f.undo, undefined);
});

test("Undo rejects a later edit, replacement or deletion instead of overwriting it", async () => {
  const f = fixture(household);
  await saveQuickRule(f.actions, domain, "allow", "household");
  assert.ok(f.undo);
  f.rules[0] = household;
  await assert.rejects(f.undo, /changed since/);
  f.rules[0] = { ...household, action: "allow", id: 5 };
  await assert.rejects(f.undo, /changed since/);
  f.rules.length = 0;
  await assert.rejects(f.undo, /changed since/);
  assert.equal(f.writes.length, 1);
});
