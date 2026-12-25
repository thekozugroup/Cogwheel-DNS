import type { CogwheelActions } from "@/data/context";
import type { api, Device, Rule, RuleAction } from "@/lib/api";
import type { notify } from "@/lib/toast";

type RuleActions = {
  api: Pick<typeof api, "rules" | "createRule" | "deleteRule">;
  mutate: CogwheelActions["mutate"];
  notify: Pick<typeof notify, "error" | "info">;
};

/** Only an explicit household action may omit the device from the request. */
type Target = "household" | Pick<Device, "id" | "name"> | undefined;

/** A menu click can replace an existing rule. Undo must put that rule back. */
export async function saveQuickRule(
  { api, mutate, notify }: RuleActions,
  name: string,
  action: RuleAction,
  target: Target,
) {
  const failureTitle = "Could not save the rule";
  if (target !== "household" && !target?.id?.trim()) {
    notify.error(failureTitle, "That device is unavailable. Check Devices and try again.");
    return;
  }

  // Match the server's rule key, including case and a trailing DNS root dot.
  const domain = name.trim().replace(/\.+$/, "").replace(/^\*\./, "").toLowerCase();
  const deviceId = target === "household" ? undefined : target.id.trim();
  const scope = target === "household" ? "for everyone" : `on ${target.name}`;
  const input = deviceId ? { domain, action, device_id: deviceId } : { domain, action };
  const read = async () =>
    (await api.rules(deviceId)).find((rule) => rule.domain === domain && rule.device_id === (deviceId ?? null));

  // Rules are not polled. A missing or outdated snapshot is unsafe to undo.
  let previous: Rule | undefined;
  try {
    previous = await read();
  } catch (cause) {
    notify.error(failureTitle, cause instanceof Error ? cause.message : "Could not check the existing rules.");
    return;
  }
  const verb = action === "allow" ? "allowed" : "blocked";
  if (previous?.action === action) {
    notify.info("Already a rule", `${domain} is already ${verb} ${scope}.`);
    return;
  }

  await mutate({
    key: `rule-${domain}`,
    action: () => api.createRule(input),
    successTitle: previous ? "Rule changed" : `${action === "allow" ? "Allowed" : "Blocked"} ${scope}`,
    successDetail: previous
      ? `${domain} is now ${verb} ${scope}. It was ${previous.action === "allow" ? "allowed" : "blocked"}.`
      : domain,
    failureTitle,
    undo: async (saved) => {
      // Updating a rule preserves its id and creation time. Check the action
      // too, so an older toast cannot undo a later change to the same rule.
      const current = await read();
      if (!current || current.id !== saved.id || current.created_at !== saved.created_at || current.action !== action) {
        throw new Error("That rule has changed since you saved it. Check the current rule in Lists.");
      }
      return previous ? api.createRule({ ...input, action: previous.action }) : api.deleteRule(saved.id);
    },
  });
}
