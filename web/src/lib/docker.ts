// Affichage des conteneurs Docker : image raccourcie et état court dans la langue affichée (le texte complet reste en
// infobulle)
import { messages } from "@/lib/i18n";

/** Image sans le registre (ghcr.io/…, docker.io/library/…) ; un tag ou digest en empreinte est réduit à 12 caractères. */
export function shortImage(image: string): string {
  const parts = image.split("/");
  if (parts.length > 1 && (parts[0].includes(".") || parts[0].includes(":") || parts[0] === "localhost")) parts.shift();
  if (parts.length > 1 && parts[0] === "library") parts.shift();
  return parts
    .join("/")
    .replace(/@sha256:([0-9a-f]{12})[0-9a-f]+$/, "@$1")
    .replace(/:([0-9a-f]{12})[0-9a-f]{8,}$/, ":$1");
}

const UNITS = [
  [/^second/, "second"], [/^minute/, "minute"], [/^hour/, "hour"], [/^day/, "day"], [/^week/, "week"], [/^month/, "month"], [/^year/, "year"],
] as const;

/** « 43 minutes » → « 43 min », « About an hour » → « 1 h », « Less than a second » → « 1 s » */
function duration(text: string): string {
  const t = text.trim().replace(/^About (a|an) /i, "1 ").replace(/^Less than (a|one) /i, "1 ");
  const m = /^(\d+) (\w+)$/.exec(t);
  if (!m) return t;
  const unit = UNITS.find(([re]) => re.test(m[2]))?.[1];
  if (!unit) return t;
  return messages().stacks.docker.duration(Number(m[1]), unit);
}

/** État renvoyé par Docker (« Up 43 minutes (healthy) », « Exited (0) 2 hours ago »…) en texte court. */
export function dockerStatus(status: string): string {
  const d = messages().stacks.docker;
  let m = /^Up (.+?)(?: \((healthy|unhealthy|health: starting|Paused)\))?$/.exec(status);
  if (m) {
    if (m[2] === "Paused") return d.paused(duration(m[1]));
    return [d.up(duration(m[1])), m[2] && d.health[m[2]]].filter(Boolean).join(" · ");
  }
  m = /^Exited \((\d+)\) (.+) ago$/.exec(status);
  if (m) return [d.exited(duration(m[2])), m[1] !== "0" && d.code(m[1])].filter(Boolean).join(" · ");
  m = /^Restarting \((\d+)\) (.+) ago$/.exec(status);
  if (m) return `${d.restarting} · ${d.code(m[1])}`;
  if (status === "Created") return d.created;
  if (/^Removal In Progress/.test(status)) return d.removing;
  if (/^Dead/.test(status)) return d.dead;
  return status;
}
