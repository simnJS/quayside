import { Languages } from "lucide-react";
import { revalidatePage } from "@/lib/api";
import { LANGS, setLang, useI18n, type Lang } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { buttonVariants } from "./ui/button";

/** Choix de la langue : `<select>` natif (liste du système sur mobile), invisible, posé sur un bouton « FR » ; les
 *  données de la page sont rechargées pour avoir aussi les textes du serveur dans la nouvelle langue. */
export function LangPicker() {
  const { lang, m } = useI18n();
  return (
    <label
      title={m.header.language}
      className={cn(buttonVariants({ variant: "ghost", size: "sm" }), "relative gap-1 px-1 uppercase focus-within:ring-2 focus-within:ring-ring/60 sm:px-2")}
    >
      <Languages className="hidden sm:block" />
      {lang}
      <select
        value={lang}
        aria-label={m.header.language}
        onChange={async (e) => {
          await setLang(e.target.value as Lang);
          await revalidatePage();
        }}
        className="absolute inset-0 cursor-pointer appearance-none opacity-0"
      >
        {(Object.keys(LANGS) as Lang[]).map((l) => (
          <option key={l} value={l} lang={l}>
            {LANGS[l]}
          </option>
        ))}
      </select>
    </label>
  );
}
