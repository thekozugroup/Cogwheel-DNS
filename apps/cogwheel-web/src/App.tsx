import React from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { AppLayout } from "@/components/layout/app-layout";
import { PageHeader, PageShell } from "@/components/app/page";
import { LoadingSkeleton } from "@/components/app/states";
import { navItemForPath } from "@/lib/nav";
import { OverviewScreen } from "@/routes/overview";

/**
 * Overview is bundled eagerly because it is the landing screen; every other
 * screen is split out so the appliance does not ship the editing surfaces to
 * someone who only wanted to check whether blocking is on.
 */
const ActivityScreen = React.lazy(() =>
  import("@/routes/activity").then((module) => ({ default: module.ActivityScreen })),
);
const DevicesScreen = React.lazy(() =>
  import("@/routes/devices").then((module) => ({ default: module.DevicesScreen })),
);
const ListsScreen = React.lazy(() =>
  import("@/routes/lists").then((module) => ({ default: module.ListsScreen })),
);
const SettingsScreen = React.lazy(() =>
  import("@/routes/settings").then((module) => ({ default: module.SettingsScreen })),
);

function ScreenFallback() {
  const { pathname } = useLocation();
  const title = navItemForPath(pathname)?.label ?? "Loading page";
  return (
    <PageShell>
      <PageHeader showReload={false} title={title} />
      <LoadingSkeleton rows={3} variant="cards" />
      <LoadingSkeleton className="mt-8" rows={5} variant="table" />
    </PageShell>
  );
}

function Lazy({ children }: { children: React.ReactNode }) {
  return <React.Suspense fallback={<ScreenFallback />}>{children}</React.Suspense>;
}

export function App() {
  return (
    <Routes>
      <Route element={<AppLayout />} path="/">
        <Route element={<OverviewScreen />} index />
        <Route
          element={
            <Lazy>
              <ActivityScreen />
            </Lazy>
          }
          path="activity"
        />
        <Route
          element={
            <Lazy>
              <DevicesScreen />
            </Lazy>
          }
          path="devices"
        />
        <Route
          element={
            <Lazy>
              <ListsScreen />
            </Lazy>
          }
          path="lists"
        />
        <Route
          element={
            <Lazy>
              <SettingsScreen />
            </Lazy>
          }
          path="settings"
        />
        <Route element={<Navigate replace to="/" />} path="*" />
      </Route>
    </Routes>
  );
}
