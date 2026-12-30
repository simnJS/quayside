import { useRef } from "react";
import { FolderUp, Globe, KeyRound, LayoutGrid, LogOut, Mail, Settings2, SunMoon, IdCard } from "lucide-react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { Link, usePathname } from "@/lib/nav";
import { revalidatePage } from "@/lib/api";
import { LANGS, setLang, useI18n, useT, type Lang } from "@/lib/i18n";
import { hasModule, site } from "@/lib/site";
import { canUseCdn, isAdmin, isLocalId, type User } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Avatar } from "./ui/avatar";
import { Menu, MenuChoice, MenuContent, MenuItem, MenuSeparator, MenuTrigger, SubMenu } from "./ui/menu";

/** Sections this account can open; one that is off or not allowed is absent */
function useSections(user: User) {
  const t = useT().header;
  const path = usePathname();
  return [
    { href: "/", label: t.services, icon: LayoutGrid, on: path === "/", show: true },
    { href: "/mail", label: t.mail, icon: Mail, on: path.startsWith("/mail"), show: !!user.webmail },
    { href: "/files", label: t.files, icon: FolderUp, on: path.startsWith("/files"), show: hasModule("cdn") && canUseCdn(user) },
    { href: "/admin/services", label: t.admin, icon: Settings2, on: path.startsWith("/admin"), show: isAdmin(user) },
  ].filter((s) => s.show);
}

export function Header({ user, wide }: { user: User; wide?: boolean }) {
  const t = useT().header;
  const sections = useSections(user);
  return (
    <header className="sticky top-0 z-30 border-b bg-background">
      <div className={cn("mx-auto flex h-14 items-center gap-6 px-4 sm:px-6", wide ? "max-w-[1800px]" : "max-w-7xl")}>
        <Link href="/" className="hit flex min-w-0 items-center gap-2.5 rounded-sm font-semibold tracking-tight">
          <img src="/icon.svg" alt="" className="size-7 shrink-0" />
          <span className="truncate">{site.name}</span>
        </Link>
        {sections.length > 1 && (
          <nav aria-label={t.sections} className="hidden h-full items-center gap-1 sm:flex">
            {sections.map(({ href, label, on }) => (
              <Link
                key={href} href={href} aria-current={on ? "page" : undefined}
                className={cn(
                  "inline-flex h-8 items-center rounded-md px-3 text-sm transition-colors pointer-coarse:h-10",
                  on ? "bg-muted font-medium" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {label}
              </Link>
            ))}
          </nav>
        )}
        <div className="ml-auto"><AccountMenu user={user} /></div>
      </div>
    </header>
  );
}

function AccountMenu({ user }: { user: User }) {
  const { lang, m } = useI18n();
  const t = m.header;
  const { theme = "system", setTheme } = useTheme();
  const logout = useRef<HTMLFormElement>(null);
  const local = isLocalId(user.discordId);
  const handle = local ? user.username : user.discordUsername;
  const themes = [{ value: "system", label: t.themes.system }, { value: "light", label: t.themes.light }, { value: "dark", label: t.themes.dark }];
  return (
    <>
      <Menu modal={false}>
        <MenuTrigger
          aria-label={t.menu(user.name)}
          className="flex h-10 items-center gap-2 rounded-md pr-1 pl-1 transition-colors hover:bg-muted data-[state=open]:bg-muted sm:pl-3"
        >
          <span className="hidden max-w-48 truncate text-sm sm:inline">{user.name}</span>
          <Avatar src={user.avatar} name={user.name} id={user.discordId} />
        </MenuTrigger>
        <MenuContent className="w-64">
          <div className="px-2 py-2">
            <div className="truncate font-medium">{user.name}</div>
            <div className="truncate text-xs text-muted-foreground">{[handle && `@${handle}`, user.mailbox].filter(Boolean).join(" · ")}</div>
          </div>
          <MenuSeparator />
          {site.accountUrl && <MenuItem asChild><a href={site.accountUrl}><KeyRound /> {t.account}</a></MenuItem>}
          {!local && (
            <MenuItem icon={IdCard} onSelect={() => void navigator.clipboard.writeText(user.discordId).then(() => toast.success(m.common.copied))}>
              {t.copyId}
            </MenuItem>
          )}
          <SubMenu icon={SunMoon} label={t.theme} value={themes.find((x) => x.value === theme)?.label}>
            <MenuChoice value={theme} onChange={setTheme} options={themes} />
          </SubMenu>
          <SubMenu icon={Globe} label={t.language} value={LANGS[lang]}>
            <MenuChoice
              value={lang} options={(Object.keys(LANGS) as Lang[]).map((l) => ({ value: l, label: LANGS[l], lang: l }))}
              onChange={async (l) => {
                await setLang(l);
                // Texts written by the server too
                await revalidatePage();
              }}
            />
          </SubMenu>
          <MenuSeparator />
          <MenuItem icon={LogOut} onSelect={() => logout.current?.requestSubmit()}>{t.logout}</MenuItem>
        </MenuContent>
      </Menu>
      <form ref={logout} action="/api/auth/logout" method="post" hidden />
    </>
  );
}

/** Sections at the bottom of a phone, under the thumb and with their names */
function BottomBar({ user, className }: { user: User; className?: string }) {
  const t = useT().header;
  const sections = useSections(user);
  if (sections.length < 2) return null;
  return (
    <nav aria-label={t.sections} className={cn("grid shrink-0 auto-cols-fr grid-flow-col border-t bg-background pb-[env(safe-area-inset-bottom)] sm:hidden", className)}>
      {sections.map(({ href, label, icon: Icon, on }) => (
        <Link key={href} href={href} aria-current={on ? "page" : undefined}
          className={cn("grid h-14 content-center justify-items-center gap-1 text-xs outline-offset-[-2px]", on ? "font-medium text-link" : "text-muted-foreground")}>
          <Icon className="size-5" /> {label}
        </Link>
      ))}
    </nav>
  );
}

/** `full`: full-height application under the header (webmail), without margins nor page scroll */
export function Shell({ user, children, full }: { user: User; children: React.ReactNode; full?: boolean }) {
  if (full) {
    return (
      <div data-full="" className="flex h-dvh flex-col overflow-hidden">
        <Header user={user} wide />
        <div className="min-h-0 flex-1">{children}</div>
        <BottomBar user={user} />
      </div>
    );
  }
  return (
    <div className="min-h-dvh">
      <Header user={user} />
      <main className="mx-auto max-w-7xl px-4 pt-6 pb-28 sm:px-6 sm:pt-8 sm:pb-16">{children}</main>
      <BottomBar user={user} className="fixed inset-x-0 bottom-0 z-30" />
    </div>
  );
}
