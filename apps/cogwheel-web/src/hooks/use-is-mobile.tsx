import { useSyncExternalStore } from "react";

// Match Tailwind's md breakpoint, including a larger default font in the
// browser. A drawer rendered into the desktop column would hide the menu.
const mobile = window.matchMedia("(width < 48rem)");

function subscribe(onChange: () => void) {
  mobile.addEventListener("change", onChange);
  return () => mobile.removeEventListener("change", onChange);
}

export function useIsMobile() {
  return useSyncExternalStore(subscribe, () => mobile.matches);
}
