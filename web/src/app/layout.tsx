import { useEffect } from "react";
import { Outlet, useMatches } from "react-router";
import { ThemeProvider } from "next-themes";
import { Toaster } from "sonner";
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

export function RootLayout() {
  useTitle();
  return (
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
      <Outlet />
      <Toaster richColors position="bottom-right" theme="system" />
    </ThemeProvider>
  );
}
