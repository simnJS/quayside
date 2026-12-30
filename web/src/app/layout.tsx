import { useEffect } from "react";
import { Outlet, useMatches, useNavigation } from "react-router";
import { ThemeProvider, useTheme } from "next-themes";
import { CircleAlert, CircleCheck } from "lucide-react";
import { Toaster } from "sonner";
import { AskHost } from "@/components/ask";
import { TooltipProvider } from "@/components/ui/tooltip";
import type { Page } from "@/lib/api";
import { useT } from "@/lib/i18n";
import { pageTitle } from "@/lib/site";
import "@/fonts/fonts.css";
import "./globals.css";

/** Titre de l'onglet : « <page> · <SITE_NAME> », comme les métadonnées de la version Next. Titre fixe d'une route sans
 *  données (`handle.title` : section des textes qui a un `title`), sinon celui que donne le serveur avec la page. */
function useTitle() {
  const t = useT();
  const matches = useMatches();
  const leaf = matches[matches.length - 1];
  const fixed = (leaf?.handle as { title?: "login" } | undefined)?.title;
  const title = fixed ? t[fixed].title : ((leaf?.data as Page<unknown> | undefined)?.title ?? null);
  useEffect(() => {
    document.title = pageTitle(title);
  }, [title]);
}

/** Thin bar at the top while the next page loads; it appears only when that takes a moment (see `delay`) */
function Loading() {
  const { state } = useNavigation();
  if (state === "idle") return null;
  return (
    <div role="progressbar" className="fixed inset-x-0 top-0 z-[80] h-0.5 animate-fade overflow-hidden [animation-delay:200ms] [animation-fill-mode:backwards]">
      <div className="h-full w-full animate-pulse bg-primary" />
    </div>
  );
}

function Toasts() {
  const { resolvedTheme } = useTheme();
  return (
    <Toaster
      position="bottom-right" theme={resolvedTheme === "dark" ? "dark" : "light"} mobileOffset={{ bottom: 76 }}
      icons={{ success: <CircleCheck className="size-4 text-success-text" />, error: <CircleAlert className="size-4 text-destructive-text" /> }}
      style={{ "--normal-bg": "var(--popover)", "--normal-border": "var(--border)", "--normal-text": "var(--foreground)", "--border-radius": "10px", fontFamily: "inherit" } as React.CSSProperties}
    />
  );
}

export function RootLayout() {
  useTitle();
  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem disableTransitionOnChange>
      <TooltipProvider delayDuration={300}>
        <Loading />
        <Outlet />
        <AskHost />
        <Toasts />
      </TooltipProvider>
    </ThemeProvider>
  );
}
