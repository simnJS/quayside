import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, redirect, RouterProvider, useRouteError } from "react-router";
import { HttpError, onRevalidate, pageLoader } from "@/lib/api";
import { initI18n } from "@/lib/i18n";
import { RootLayout } from "@/app/layout";
import { NotFound, RootError } from "@/app/not-found";
import LoginPage from "@/app/login/page";
import Home from "@/app/page";
import { AdminError, AdminLayout } from "@/app/admin/layout";

/** Erreur d'une page admin : 404 relancée vers la racine (pleine page, comme Next), sinon message dans le layout */
function AdminBoundary() {
  const error = useRouteError();
  if (error instanceof HttpError && error.status === 404) throw error;
  return <AdminError />;
}

type Module = { default: React.ComponentType };

/** Page whose code is fetched the first time it is opened, together with its data: nobody pays for what they do not use */
const page = (path: string, load: () => Promise<Module>) => ({
  path, loader: pageLoader, lazy: async () => ({ Component: (await load()).default }),
});

const router = createBrowserRouter([
  {
    Component: RootLayout,
    ErrorBoundary: RootError,
    HydrateFallback: () => null,
    children: [
      { path: "/login", Component: LoginPage, handle: { title: "login" } },
      { path: "/", loader: pageLoader, Component: Home },
      page("/files", () => import("@/app/files/page")),
      {
        // Webmail : la navigation interne (?t=…) ne recharge pas les données de la page
        ...page("/mail", () => import("@/app/mail/page")),
        shouldRevalidate: ({ currentUrl, nextUrl }: { currentUrl: URL; nextUrl: URL }) => currentUrl.pathname !== nextUrl.pathname,
      },
      {
        path: "/admin",
        Component: AdminLayout,
        children: [
          { index: true, loader: () => redirect("/admin/services") },
          ...[
            page("services", () => import("@/app/admin/services/page")),
            page("users", () => import("@/app/admin/users/page")),
            page("mail", () => import("@/app/admin/mail/page")),
            page("lists", () => import("@/app/admin/lists/page")),
            page("stacks", () => import("@/app/admin/stacks/page")),
            page("stacks/new", () => import("@/app/admin/stacks/new/page")),
            page("stacks/:name", () => import("@/app/admin/stacks/[name]/page")),
            page("monitoring", () => import("@/app/admin/monitoring/page")),
            page("events", () => import("@/app/admin/events/page")),
          ].map((r) => ({ ...r, ErrorBoundary: AdminBoundary })),
        ],
      },
      { path: "*", Component: NotFound },
    ],
  },
]);

onRevalidate(() => router.revalidate());

// The hub was updated since this tab was opened: the code of the page asked for has another name now. Reloading gets it;
// once at most every 10 s, in case it is really missing.
window.addEventListener("vite:preloadError", () => {
  const last = Number(sessionStorage.getItem("reloaded") ?? 0);
  if (Date.now() - last < 10_000) return;
  sessionStorage.setItem("reloaded", String(Date.now()));
  location.reload();
});

// Le dictionnaire se charge pendant que le routeur charge les données de la page
initI18n().then(() =>
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <RouterProvider router={router} />
    </StrictMode>,
  ),
);
