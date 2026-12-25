import React from "react";
import { api, type CheckResult } from "@/lib/api";
import { checkSentence, domainProblem, isRuleDomain, normalizeDomain } from "@/lib/derive";
import { notify } from "@/lib/toast";
import { useSnapshot } from "@/data/context";
import { Button } from "@/components/ui/button";
import { Status } from "@/components/ui/status";
import { SectionCard } from "@/components/app/section-card";
import { SelectField } from "@/components/app/select-field";
import { DomainField, RowButtonSlot } from "@/routes/rule-fields";

const HOUSEHOLD = "household";

export function CheckDomain() {
  const { devices } = useSnapshot("devices");
  const [domain, setDomain] = React.useState("");
  const [client, setClient] = React.useState(HOUSEHOLD);
  const [answer, setAnswer] = React.useState<CheckResult | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [error, setError] = React.useState<string | undefined>();
  const inputRef = React.useRef<HTMLInputElement>(null);

  const run = async (event: React.FormEvent) => {
    event.preventDefault();
    if (checking) return;
    const normalized = normalizeDomain(domain);
    const problem = domainProblem(domain, isRuleDomain(normalized));
    if (problem) {
      setError(problem);
      inputRef.current?.focus();
      return;
    }
    setDomain(normalized);
    setChecking(true);
    try {
      setAnswer(await api.check(normalized, client === HOUSEHOLD ? undefined : client));
    } catch {
      notify.error("Could not check that domain", "The control plane did not answer.");
    } finally {
      setChecking(false);
    }
  };

  return (
    <SectionCard
      description="Ask what would happen right now, without waiting for the device to try."
      title="Check a domain"
    >
      <div className="@container/rule-form space-y-4">
        <form
          aria-label="Check a domain"
          className="grid max-w-3xl items-start gap-3 @min-[32rem]/rule-form:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_auto]"
          noValidate
          onSubmit={(event) => void run(event)}
          role="search"
        >
          <DomainField
            className="min-w-0"
            error={error}
            inputRef={inputRef}
            onChange={(value) => {
              setDomain(value);
              setError(undefined);
            }}
            searchTarget
            value={domain}
          />
          {/* The household is a real option, not a placeholder: it is the
              answer an unnamed device gets, and it was the value selected. */}
          <SelectField
            className="min-w-0"
            label="As device"
            onChange={setClient}
            options={[
              { value: HOUSEHOLD, label: "The household" },
              ...devices.map((device) => ({ value: device.ip_address, label: device.name })),
            ]}
            value={client}
          />
          <RowButtonSlot>
            <Button isLoading={checking} type="submit" variant="outline">
              Check
            </Button>
          </RowButtonSlot>
        </form>

        <div aria-live="polite">
          {answer ? (
            <p className="flex max-w-3xl items-start gap-2 rounded-2xl bg-surface p-3 text-foreground text-sm">
              <Status
                className="mt-1.5"
                size="sm"
                variant={answer.verdict === "block" ? "destructive" : "success"}
              />
              <span className="min-w-0 wrap-anywhere">{checkSentence(answer)}</span>
            </p>
          ) : null}
        </div>
      </div>
    </SectionCard>
  );
}
