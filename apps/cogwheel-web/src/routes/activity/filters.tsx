import React from "react";
import { ListFilterIcon, SearchIcon } from "lucide-react";
import type { Device } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SegmentGroup, SegmentGroupItem, SegmentGroupItemText } from "@/components/ui/segment-group";
import { SelectField } from "@/components/app/select-field";
import { FormField, GroupLabel } from "@/components/app/form-field";
import { IpAddress } from "@/components/app/ip-address";
import { VERDICTS, type Verdict } from "./model";

/**
 * The domain field, the device and the verdict.
 *
 * Keep domain search in reach on every screen. The device and verdict fit on
 * the same row when the card is wide enough, or fold behind Filters on a
 * tighter layout.
 */
export function QueryFilters({
  devices,
  search,
  onSearch,
  device,
  onDevice,
  verdict,
  onVerdict,
  initiallyOpen,
}: {
  devices: Device[];
  search: string;
  onSearch: (value: string) => void;
  device: string;
  onDevice: (value: string) => void;
  verdict: Verdict;
  onVerdict: (value: Verdict) => void;
  /** A link that arrives filtered by device or verdict opens the folded filters on a phone. */
  initiallyOpen: boolean;
}) {
  const [open, setOpen] = React.useState(initiallyOpen);
  const verdictLabelId = React.useId();
  const panelId = React.useId();
  const folded = (device !== "all" ? 1 : 0) + (verdict !== "all" ? 1 : 0);

  const deviceOptions = React.useMemo(() => {
    const options = [
      { value: "all", label: "All devices" },
      ...devices.map((entry) => ({ value: entry.ip_address, label: `${entry.name} (${entry.ip_address})` })),
      { value: "unnamed", label: "Unnamed devices" },
    ];
    // A deep link can name a single IP that has no saved device. Without
    // an option for it, the native select would misleadingly show All.
    if (!options.some((option) => option.value === device)) options.push({ value: device, label: device });
    return options;
  }, [device, devices]);

  return (
    <div className="@container/filters mb-4">
      <div className="grid grid-cols-1 items-start gap-3 @min-[19rem]/filters:grid-cols-[minmax(0,1fr)_auto] @min-[42rem]/filters:grid-cols-[minmax(0,1.6fr)_minmax(10rem,1fr)_auto]">
        <FormField className="min-w-0" label="Domain contains">
          <div className="relative">
            <SearchIcon aria-hidden className="pointer-events-none absolute inset-y-0 start-3 my-auto hidden size-4 text-muted-foreground @min-[12rem]/filters:block" />
            <Input
              autoComplete="off"
              className="px-[12px] @min-[12rem]/filters:ps-9"
              data-screen-search="true"
              onChange={(event) => onSearch(event.target.value)}
              placeholder="example.com"
              spellCheck={false}
              type="search"
              value={search}
            />
          </div>
        </FormField>
        <Button
          aria-controls={panelId}
          aria-expanded={open}
          className="self-end justify-self-start @min-[42rem]/filters:hidden"
          onClick={() => setOpen((current) => !current)}
          variant="outline"
        >
          <ListFilterIcon aria-hidden />
          Filters
          {folded > 0 ? (
            <span className="tabular text-muted-foreground">
              {folded}
              <span className="sr-only"> active</span>
            </span>
          ) : null}
        </Button>
        <div className={cn("contents", !open && "@max-[42rem]/filters:hidden")} id={panelId}>
          <div className="@container/device col-span-full min-w-0 @min-[42rem]/filters:col-span-1">
            <SelectField
              className="[&_select]:text-ellipsis"
              label="Device"
              onChange={onDevice}
              options={deviceOptions}
              value={device}
            />
            {/* The native picker exposes the full option to assistive technology,
                but its closed face can only show a single line. */}
            {device !== "all" && device !== "unnamed" ? (
              <p
                aria-hidden="true"
                className={cn(
                  "mt-1.5 text-balance wrap-anywhere font-mono text-muted-foreground text-xs select-text",
                  device.length <= 15 && "@min-[14rem]/device:hidden",
                )}
              >
                <IpAddress value={device} />
              </p>
            ) : null}
          </div>
          <div className="col-span-full flex min-w-0 flex-col gap-2 @min-[42rem]/filters:col-span-1">
            <GroupLabel id={verdictLabelId}>Verdict</GroupLabel>
            <SegmentGroup
              aria-labelledby={verdictLabelId}
              className="grid w-full grid-cols-1 @max-[15rem]/filters:data-[variant=default]:rounded-2xl @min-[15rem]/filters:grid-cols-3 @min-[42rem]/filters:flex @min-[42rem]/filters:w-fit"
              onValueChange={(details) => {
                const next = VERDICTS.find((option) => option === details.value);
                if (next) onVerdict(next);
              }}
              value={verdict}
            >
              {VERDICTS.map((option) => (
                <SegmentGroupItem className="min-w-0 flex-1 px-2 py-1 @min-[42rem]/filters:px-3" key={option} value={option}>
                  <SegmentGroupItemText className="text-sm capitalize">{option}</SegmentGroupItemText>
                </SegmentGroupItem>
              ))}
            </SegmentGroup>
          </div>
        </div>
      </div>
    </div>
  );
}
