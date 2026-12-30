import { Link } from "@/lib/nav";
import { FolderUp, LayoutGrid, LogOut, Mail, Shield } from "lucide-react";
import type { User } from "@/lib/types";
import { canUseCdn, isAdmin } from "@/lib/types";
import { Avatar } from "./ui/avatar";
import { Button, buttonVariants } from "./ui/button";
import { ThemeToggle } from "./theme-toggle";
import { LangPicker } from "./lang-picker";
import { useT } from "@/lib/i18n";
import { hasModule, site } from "@/lib/site";
import { cn } from "@/lib/utils";

const CHIP = "flex items-center gap-2 rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring/60 sm:border sm:bg-card sm:py-1 sm:pr-1 sm:pl-3";

function Me({ user }: { user: User }) {
  return (
    <>
      <span className="hidden text-sm font-medium sm:inline">{user.name}</span>
      <Avatar src={user.avatar} name={user.name} className="size-7" />
    </>
  );
}

export function Header({ user, wide }: { user: User; wide?: boolean }) {
  const t = useT();
  return (
    <header className="sticky top-0 z-30 border-b bg-background/70 backdrop-blur-xl">
      <div className={cn("mx-auto flex h-14 items-center gap-2 px-4 sm:gap-3", wide ? "max-w-[1800px]" : "max-w-6xl")}>
        <Link href="/" className="flex shrink-0 items-center gap-2 font-semibold tracking-tight">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/icon.svg" alt="" className="size-7" />
          <span>{site.name}</span>
          {site.baseDomain && <span className="hidden text-muted-foreground sm:inline">· {site.baseDomain}</span>}
        </Link>
        <nav className="flex items-center gap-0.5 sm:ml-4 sm:gap-1">
          <Link href="/" aria-label={t.header.services} title={t.header.services} className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "px-2 sm:px-3")}>
            <LayoutGrid className="sm:hidden" /> <span className="hidden sm:inline">{t.header.services}</span>
          </Link>
          {user.webmail && (
            <Link href="/mail" aria-label={t.header.mail} title={t.header.mail} className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "px-2 sm:px-3")}>
              <Mail /> <span className="hidden sm:inline">{t.header.mail}</span>
            </Link>
          )}
          {hasModule("cdn") && canUseCdn(user) && (
            <Link href="/files" aria-label={t.header.files} title={t.header.files} className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "px-2 sm:px-3")}>
              <FolderUp /> <span className="hidden sm:inline">{t.header.files}</span>
            </Link>
          )}
          {isAdmin(user) && (
            <Link href="/admin/services" aria-label={t.header.admin} title={t.header.admin} className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "px-2 sm:px-3")}>
              <Shield /> <span className="hidden sm:inline">{t.header.admin}</span>
            </Link>
          )}
        </nav>
        <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-2">
          <LangPicker />
          <ThemeToggle />
          {site.accountUrl ? (
            <a href={site.accountUrl} title={t.header.account} aria-label={t.header.account} className={cn(CHIP, "transition hover:border-primary/50 hover:bg-muted")}>
              <Me user={user} />
            </a>
          ) : (
            <div className={CHIP}><Me user={user} /></div>
          )}
          <form action="/api/auth/logout" method="post">
            <Button variant="ghost" size="icon" aria-label={t.header.logout} title={t.header.logout}>
              <LogOut />
            </Button>
          </form>
        </div>
      </div>
    </header>
  );
}

/** `full` : application plein écran sous l'en-tête (webmail), sans marges ni défilement de page */
export function Shell({ user, children, full }: { user: User; children: React.ReactNode; full?: boolean }) {
  if (full) {
    return (
      <div className="flex h-dvh flex-col overflow-hidden">
        <Header user={user} wide />
        <div className="min-h-0 flex-1">{children}</div>
      </div>
    );
  }
  return (
    <div className="relative min-h-dvh">
      <div className="bg-grid pointer-events-none absolute inset-x-0 top-0 -z-10 h-[480px]" />
      <Header user={user} />
      <main className="mx-auto max-w-6xl px-4 py-8">{children}</main>
    </div>
  );
}
