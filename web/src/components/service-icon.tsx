import { BarChart3, Boxes, FolderLock, Gamepad2, Globe, Inbox, Mail, Network, ShieldCheck } from "lucide-react";

const ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  traefik: Network,
  analytics: BarChart3,
  mail: Inbox,
  webmail: Inbox,
  "mail-admin": Mail,
  admins: ShieldCheck,
};

/** Other services: first word found in the slug */
const BY_WORD: [string, React.ComponentType<{ className?: string }>][] = [
  ["mail", Mail], ["cdn", FolderLock], ["roblox", Gamepad2], ["game", Gamepad2], ["minecraft", Gamepad2], ["site", Globe],
];

export function ServiceIcon({ slug, className }: { slug: string; className?: string }) {
  const Icon = ICONS[slug] ?? BY_WORD.find(([word]) => slug.includes(word))?.[1] ?? Boxes;
  return <Icon className={className} />;
}
