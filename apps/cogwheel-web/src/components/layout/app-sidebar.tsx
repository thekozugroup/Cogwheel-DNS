import { NavLink, useLocation } from "react-router-dom";
import { PRIMARY_NAV, shortcutHint, type NavItem } from "@/lib/nav";
import { cn } from "@/lib/utils";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar";
import { Kbd } from "@/components/ui/kbd";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { Mark } from "@/components/layout/mark";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { useTheme } from "@/hooks/use-theme";
import {
  ProtectionDot,
  ProtectionPanel,
  ProtectionRailButton,
} from "@/components/layout/protection";
import { useProtectionSummary } from "@/components/layout/protection-state";

function NavRow({ item, onNavigate }: { item: NavItem; onNavigate: () => void }) {
  const location = useLocation();
  const active = item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to);
  const hint = shortcutHint(item);

  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        isActive={active}
        tooltip={hint ? `${item.label} (${hint})` : item.label}
      >
        <NavLink onClick={onNavigate} to={item.to}>
          {/* The active row is marked by its surface and text colour, plus the
              aria-current NavLink sets. No accent rule down the edge. */}
          <item.icon aria-hidden className="size-[18px]" />
          <span className="min-w-0 flex-1 text-start [overflow-wrap:anywhere] group-data-[collapsible=icon]:sr-only">{item.label}</span>
          {/* aria-hidden: the link's name is "Activity", not "Activity ⌘2".
              Printed only where it is bound (a Mac) and only for a pointer
              that has a keyboard beside it — not on a touch screen. */}
          {hint ? (
            <Kbd aria-hidden className="bg-transparent text-current opacity-80 pointer-coarse:hidden group-data-[collapsible=icon]:hidden">
              {hint}
            </Kbd>
          ) : null}
        </NavLink>
      </SidebarMenuButton>
    </SidebarMenuItem>
  );
}

/**
 * The mark, the product's name and — on the icon rail, where the name is gone —
 * a status dot on the tile, so a collapsed sidebar still says whether the
 * household is protected. The dot's word is in the link's name and tooltip.
 */
function Brand({ onNavigate }: { onNavigate: () => void }) {
  const { state: sidebar, isMobile } = useSidebar();
  const { state } = useProtectionSummary();
  const rail = sidebar === "collapsed" && !isMobile;

  const link = (
    // In the phone drawer the sheet's Close sits at the header's far end, so
    // the link stops short of it instead of running underneath.
    <NavLink
      className={cn(
        "flex min-h-[44px] min-w-0 items-center gap-[10px] rounded-lg text-foreground hover:text-sidebar-foreground group-data-[collapsible=icon]:w-full group-data-[collapsible=icon]:justify-center",
        isMobile && "me-[52px]",
      )}
      onClick={onNavigate}
      to="/"
    >
      <span className="relative flex size-[32px] shrink-0 items-center justify-center">
        <Mark className="size-[32px]" />
        {rail ? <ProtectionDot className="absolute -end-1 -top-1" /> : null}
      </span>
      <span className="display-tight min-w-0 text-[min(1.25rem,26px)] font-semibold group-data-[collapsible=icon]:hidden">
        Cogwheel
      </span>
      {rail ? <span className="sr-only">Cogwheel, {state.label}</span> : null}
    </NavLink>
  );

  return (
    <Tooltip positioning={{ placement: "right" }}>
      <TooltipTrigger asChild>{link}</TooltipTrigger>
      <TooltipContent hidden={!rail}>Cogwheel · {state.label}</TooltipContent>
    </Tooltip>
  );
}

export function AppSidebar() {
  const { isMobile, setOpenMobile, state } = useSidebar();
  const rail = state === "collapsed" && !isMobile;
  // Follow changes to the system appearance even with the phone drawer closed.
  const theme = useTheme();

  const closeOnMobile = () => {
    if (isMobile) setOpenMobile(false);
  };

  return (
    <Sidebar>
      <SidebarHeader className="flex-row items-center justify-between gap-1 px-[20px] pt-[20px] pb-[28px] group-data-[collapsible=icon]:flex-col group-data-[collapsible=icon]:px-1">
        <Brand onNavigate={closeOnMobile} />
        {!isMobile && <SidebarTrigger className="text-sidebar-foreground" />}
      </SidebarHeader>

      <SidebarContent className="gap-0">
        {/* No "Navigation" label: five links under a product name are
            navigation, and the heading said so to nobody. The <nav> says it
            to the people it is for. */}
        <SidebarGroup className="pb-8">
          <nav aria-label="Main">
            <SidebarMenu>
              {PRIMARY_NAV.map((item) => (
                <NavRow item={item} key={item.to} onNavigate={closeOnMobile} />
              ))}
            </SidebarMenu>
          </nav>
        </SidebarGroup>

        <SidebarGroup aria-label="Protection" className="mt-auto pb-[16px] group-data-[collapsible=icon]:items-center" role="group">
          {rail ? <ProtectionRailButton /> : <ProtectionPanel />}
        </SidebarGroup>
        <SidebarFooter className="px-[14px] pt-0 pb-[16px] group-data-[collapsible=icon]:hidden">
          <ThemeToggle {...theme} />
        </SidebarFooter>
      </SidebarContent>
    </Sidebar>
  );
}
