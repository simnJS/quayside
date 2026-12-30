import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, redirect, RouterProvider, useRouteError } from "react-router";
import { HttpError, onRevalidate, pageLoader } from "@/lib/api";
import { initI18n } from "@/lib/i18n";
import { RootLayout } from "@/app/layout";
import { NotFound, RootError } from "@/app/not-found";
import LoginPage from "@/app/login/page";
import Home from "@/app/page";
import FilesPage from "@/app/files/page";
import { AdminError, AdminLayout } from "@/app/admin/layout";
import ServicesPage from "@/app/admin/services/page";
import UsersPage from "@/app/admin/users/page";
import MailPage from "@/app/admin/mail/page";
import ListsPage from "@/app/admin/lists/page";
import StacksPage from "@/app/admin/stacks/page";
import NewStackPage from "@/app/admin/stacks/new/page";
import StackPage from "@/app/admin/stacks/[name]/page";
import MonitoringPage from "@/app/admin/monitoring/page";
import EventsPage from "@/app/admin/events/page";

/** Erreur d'une page admin : 404 relancée vers la racine (pleine page, comme Next), sinon message dans le layout */
function AdminBoundary() {
  const error = useRouteError();
  if (error instanceof HttpError && error.status === 404) throw error;
  return <AdminError />;
}

const page = (path: string, Component: React.ComponentType) => ({ path, loader: pageLoader, Component });

const router = createBrowserRouter([
  {
    Component: RootLayout,
    ErrorBoundary: RootError,
    children: [
      { path: "/login", Component: LoginPage, handle: { title: "login" } },
      page("/", Home),
      page("/files", FilesPage),
      {
        // Webmail : chargé à la demande (le reste du hub ne paie pas son poids) ; la navigation interne (?t=…)
        // ne recharge pas les données de la page
        path: "/mail",
        loader: pageLoader,
        lazy: async () => ({ Component: (await import("@/app/mail/page")).default }),
        shouldRevalidate: ({ currentUrl, nextUrl }: { currentUrl: URL; nextUrl: URL }) => currentUrl.pathname !== nextUrl.pathname,
      },
      {
        path: "/admin",
        Component: AdminLayout,
        children: [
          { index: true, loader: () => redirect("/admin/services") },
          ...[
            page("services", ServicesPage),
            page("users", UsersPage),
            page("mail", MailPage),
            page("lists", ListsPage),
            page("stacks", StacksPage),
            page("stacks/new", NewStackPage),
            page("stacks/:name", StackPage),
            page("monitoring", MonitoringPage),
            page("events", EventsPage),
          ].map((r) => ({ ...r, ErrorBoundary: AdminBoundary })),
        ],
      },
      { path: "*", Component: NotFound },
    ],
  },
]);

onRevalidate(() => router.revalidate());

// Le dictionnaire se charge pendant que le routeur charge les données de la page
initI18n().then(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <RouterProvider router={router} />
    </StrictMode>,
  ),
);
