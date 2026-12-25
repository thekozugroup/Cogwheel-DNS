import { MonitorIcon, MoonIcon, SunIcon } from "lucide-react";
import { SegmentGroup, SegmentGroupItem, SegmentGroupItemText } from "@/components/ui/segment-group";
import type { useTheme, ThemePreference } from "@/hooks/use-theme";

const OPTIONS: { value: ThemePreference; label: string; icon: React.ElementType }[] = [
  { value: "light", label: "Light", icon: SunIcon },
  { value: "dark", label: "Dark", icon: MoonIcon },
  { value: "system", label: "System", icon: MonitorIcon },
];

export function ThemeToggle({ preference, setPreference }: ReturnType<typeof useTheme>) {
  return (
    <SegmentGroup
      aria-label="Colour theme"
      className="@container/theme"
      onValueChange={(details) => {
        if (details.value) setPreference(details.value as ThemePreference);
      }}
      value={preference}
    >
      {OPTIONS.map((option) => (
        <SegmentGroupItem
          className="min-w-0 flex-1 px-[4px] py-1"
          key={option.value}
          title={option.label}
          value={option.value}
        >
          <SegmentGroupItemText className="flex items-center gap-1.5 text-xs">
            <option.icon aria-hidden className="size-3.5" />
            <span className="@max-[12rem]/theme:sr-only">{option.label}</span>
          </SegmentGroupItemText>
        </SegmentGroupItem>
      ))}
    </SegmentGroup>
  );
}
