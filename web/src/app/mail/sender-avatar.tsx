import { Avatar } from "@/components/ui/avatar";
import type { Address } from "@/lib/jmap";
import { displayName } from "./format";

/** Initials on a colour that goes with the address; no picture is asked from anyone */
export function SenderAvatar({ address, className }: { address: Address | null | undefined; className?: string }) {
  return <Avatar name={displayName(address)} id={address?.email ?? ""} className={className ?? "size-9"} />;
}
