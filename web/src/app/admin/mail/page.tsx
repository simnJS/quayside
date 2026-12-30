import { usePage } from "@/lib/nav";
import { MailPanel, type Box } from "./mail-panel";

export default function MailPage() {
  const { data } = usePage<{ domains: string[]; boxes: Box[]; homes?: Record<string, string> }>();
  return <MailPanel domains={data.domains} boxes={data.boxes} homes={data.homes ?? {}} />;
}
