import { Archive, FilePen, Inbox, Send, ShieldAlert, Trash2 } from "lucide-react";
import type { Role } from "@/lib/jmap";

/** Icon of the special folders; the others have a plain folder */
export const ROLE_ICON: Partial<Record<NonNullable<Role>, React.ComponentType<{ className?: string }>>> = {
  inbox: Inbox, drafts: FilePen, sent: Send, archive: Archive, junk: ShieldAlert, trash: Trash2,
};
