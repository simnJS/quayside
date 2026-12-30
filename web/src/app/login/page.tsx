import { useSearchParams } from "react-router";
import { LogIn } from "lucide-react";
import { DiscordIcon } from "@/components/discord-icon";
import { buttonVariants } from "@/components/ui/button";
import { ThemeToggle } from "@/components/theme-toggle";
import { LangPicker } from "@/components/lang-picker";
import { useT } from "@/lib/i18n";
import { site } from "@/lib/site";

// Déjà connecté (sans erreur) : le serveur redirige vers / avant de servir la page
export default function LoginPage() {
  const t = useT();
  const [params] = useSearchParams();
  const error = params.get("error");
  const next = params.get("next");
  // Discord alone, or accounts of this hub (the sign-in page then offers all there is)
  const discordOnly = site.discord && !site.password;
  const href = `/api/auth/login${next?.startsWith("/") ? `?next=${encodeURIComponent(next)}` : ""}`;
  return (
    <div className="relative grid min-h-dvh place-items-center overflow-hidden px-4">
      <div className="bg-grid pointer-events-none absolute inset-0 -z-10" />
      <div className="absolute top-4 right-4 flex items-center gap-1"><LangPicker /><ThemeToggle /></div>
      <div className="w-full max-w-sm text-center">
        <img src="/icon.svg" alt="" className="mx-auto size-16 drop-shadow-[0_10px_30px_rgba(99,102,241,.45)]" />
        <h1 className="mt-6 text-3xl font-semibold tracking-tight">{site.name} {site.baseDomain}</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          {discordOnly ? t.login.introDiscord : t.login.intro}
        </p>
        {error && (
          <p className="mt-6 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>
        )}
        {/* Lien simple (pas de fetch) : la connexion est une redirection complète */}
        <a href={href} className={buttonVariants({ variant: discordOnly ? "discord" : "default", size: "lg", className: "mt-8 w-full" })}>
          {discordOnly ? <><DiscordIcon className="size-5" /> {t.login.signInDiscord}</> : <><LogIn className="size-5" /> {t.login.signIn}</>}
        </a>
        <p className="mt-6 text-xs text-muted-foreground">{discordOnly ? t.login.noAccessDiscord : t.login.noAccess}</p>
      </div>
    </div>
  );
}
