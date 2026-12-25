import React from "react";
import { CheckIcon, ChevronDownIcon, CopyIcon, RouterIcon, ShieldOffIcon } from "lucide-react";
import { dnsTarget, preferredDnsTarget } from "@/lib/derive";
import { notify } from "@/lib/toast";
import { cn } from "@/lib/utils";
import { IconButton } from "@/components/ui/icon-button";
import { IpAddress } from "@/components/app/ip-address";
import { SectionCard } from "@/components/app/section-card";
import { EmptyState } from "@/components/app/states";

const PLATFORMS = [
  { name: "Android", steps: "Wi-Fi settings → Modify network → IP settings → Static → DNS 1." },
  { name: "iPhone, iPad and Mac", steps: "Wi-Fi → Info → Configure DNS → Manual." },
  { name: "Windows", steps: "Network & Internet → Hardware properties → DNS server assignment → Edit." },
];

type DnsTargets = { targets: string[]; port: number };

function CopyAddress({ target }: { target: string }) {
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 2_000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(target);
      setCopied(true);
    } catch {
      // Most appliances are served over plain HTTP on a LAN. Clipboard
      // access may be unavailable, so the address is always selectable.
      notify.error("Could not copy", "Select the address and copy it by hand.");
    }
  };

  return (
    <>
      <IconButton className="size-[36px]" label={copied ? `Copied ${target}` : `Copy ${target}`} onClick={() => void copy()}>
        {copied ? <CheckIcon aria-hidden /> : <CopyIcon aria-hidden />}
      </IconButton>
      <span aria-live="polite" className="sr-only">{copied ? `Copied ${target}` : ""}</span>
    </>
  );
}

/** After setup the address stays one click away. Expand the instructions
 * in place for more addresses or to connect another device. */
export function DnsSummary({ targets, port }: DnsTargets) {
  const [open, setOpen] = React.useState(false);
  const id = React.useId();
  const preferred = preferredDnsTarget(targets);
  const first = preferred?.target;

  return (
    <>
      <div className="flex min-w-0 items-center gap-2 rounded-3xl bg-card p-gutter @min-[35rem]/page:col-span-2 @min-[53rem]/page:col-span-1">
        <span className="flex size-[44px] shrink-0 items-center justify-center rounded-full bg-surface @max-[14rem]/page:hidden">
          <RouterIcon aria-hidden className="size-5 stroke-[1.7]" />
        </span>
        <div className="ms-[4px] min-w-0 flex-1">
          <button
            aria-controls={id}
            aria-expanded={open}
            className="flex max-w-full items-center gap-1 rounded-md text-left text-base font-medium tracking-tight [overflow-wrap:anywhere] hover:underline pointer-coarse:min-h-[44px]"
            onClick={() => setOpen(!open)}
            type="button"
          >
            <span>DNS server<span className="sr-only"> · Connect your devices</span></span>
            <ChevronDownIcon aria-hidden className={cn("size-4 shrink-0 transition-transform", open && "rotate-180")} />
          </button>
          <p className="text-[0.8125rem] text-muted-foreground [overflow-wrap:anywhere]">
            {first ? <span className="select-all font-mono"><IpAddress value={first} /></span> : "No address to advertise"}
            {port !== 53 && first ? ` · port ${port}` : null}
            {preferred?.local ? " · This host only" : null}
            {targets.length > 1 ? ` +${targets.length - 1} more` : null}
          </p>
        </div>
        {first ? <CopyAddress key={first} target={first} /> : null}
      </div>
      <div className="col-span-full" hidden={!open} id={id}>
        {open ? <ConnectCard port={port} targets={targets} /> : null}
      </div>
    </>
  );
}

export function ConnectCard({ targets, port }: DnsTargets) {
  const preferred = preferredDnsTarget(targets);
  const localOnly = preferred?.local;
  const standard = port === 53 && !localOnly && preferred?.kind !== "Hostname";

  function guidance() {
    if (!preferred) return;
    if (localOnly) return "This address works only on the host running Cogwheel. Use a LAN address before setting up router DHCP.";
    if (port !== 53) return "Most Wi-Fi and DHCP settings use DNS port 53. Test this address with a client that supports a custom port.";
    if (preferred.kind === "Hostname") return "Most Wi-Fi and DHCP settings require an IP address. Use the server’s LAN IP to configure a device.";
    return "Try the LAN address on one device before sharing it from your router over DHCP.";
  }

  return (
    <SectionCard description={guidance()} title="Connect your devices">
      {targets.length === 0 ? (
        <EmptyState
          description="The appliance could not determine its address. Set COGWHEEL_SERVER__ADVERTISED_DNS_TARGETS and apply the changes as described in Settings."
          icon={ShieldOffIcon}
          title="No address to advertise"
        />
      ) : (
        <div className="grid items-start gap-gutter @3xl/card:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <ul className="flex min-w-0 flex-col gap-2">
            {targets.map(dnsTarget).map(({ target, kind, local }) => (
              <li className="flex items-center justify-between gap-3 rounded-2xl bg-surface p-4" key={target}>
                <div className="min-w-0">
                  <span className="block select-all wrap-anywhere font-mono text-lg font-medium text-foreground">
                    <IpAddress value={target} />
                  </span>
                  <span className="block text-sm text-muted-foreground">
                    {kind} · port {port}{local ? " · This host only" : null}
                  </span>
                </div>
                <CopyAddress target={target} />
              </li>
            ))}
          </ul>
          {standard ? (
            <dl className="space-y-4">
              {PLATFORMS.map((platform) => (
                <div className="grid gap-1 @4xl/card:grid-cols-[minmax(0,10rem)_minmax(0,1fr)]" key={platform.name}>
                  <dt className="text-sm font-medium">{platform.name}</dt>
                  <dd className="text-sm text-muted-foreground">{platform.steps}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="space-y-1 text-sm [overflow-wrap:anywhere]">
              <p className="font-medium">Test a lookup</p>
              <p className="text-muted-foreground">
                {localOnly ? "On this host, " : "From a client, "}
                query example.com on port {port} and check Activity for the result.
              </p>
              {preferred?.target === "127.0.0.1" ? (
                <code className="select-all">dig @127.0.0.1 -p {port} example.com</code>
              ) : null}
            </div>
          )}
        </div>
      )}
    </SectionCard>
  );
}
