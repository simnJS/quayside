import { useSearchParams } from "react-router";
import { DiscordIcon } from "@/components/discord-icon";
import { buttonVariants } from "@/components/ui/button";
import { Segmented } from "@/components/ui/tabs";
import { Notice } from "@/components/ui/states";
import { LANGS, setLang, useI18n, type Lang } from "@/lib/i18n";
import { site } from "@/lib/site";

// Same layout as the pages of the identity server (idp/static/pages.css), where the button leads.
// Déjà connecté (sans erreur) : le serveur redirige vers / avant de servir la page
export default function LoginPage() {
  const { lang, m } = useI18n();
  const t = m.login;
  const [params] = useSearchParams();
  const error = params.get("error");
  const next = params.get("next");
  // Discord alone, or accounts of this hub (the sign-in page then offers all there is)
  const discordOnly = site.discord && !site.password;
  const href = `/api/auth/login${next?.startsWith("/") ? `?next=${encodeURIComponent(next)}` : ""}`;
  return (
    <div className="flex min-h-dvh flex-col">
      <div className="flex justify-end p-4">
        <Segmented label={m.header.language} value={lang} onChange={(l) => void setLang(l)} items={(Object.keys(LANGS) as Lang[]).sort().map((l) => ({ value: l, label: l.toUpperCase(), hint: LANGS[l] }))} />
      </div>
      <main className="grid flex-1 place-items-center px-4 pb-24">
        <div className="w-full max-w-sm text-center">
          <img src="/icon.svg" alt="" className="mx-auto size-12" />
          <h1 className="mt-5 text-2xl font-semibold tracking-tight">{site.name}</h1>
          <p className="mt-2 text-pretty text-muted-foreground">{discordOnly ? t.introDiscord : t.intro}</p>
          {error && <Notice tone="danger" role="alert" className="mt-6 text-left">{error}</Notice>}
          {/* Lien simple (pas de fetch) : la connexion est une redirection complète */}
          <a href={href} className={buttonVariants({ variant: discordOnly ? "discord" : "default", size: "lg", className: "mt-6 w-full" })}>
            {discordOnly ? <><DiscordIcon /> {t.signInDiscord}</> : t.signIn}
          </a>
          <p className="mt-6 text-sm text-muted-foreground">{discordOnly ? t.noAccessDiscord : t.noAccess}</p>
        </div>
      </main>
    </div>
  );
}
