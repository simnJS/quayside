import { Mail } from "lucide-react";
import { PageHeader } from "@/components/page-header";
import { EmptyState } from "@/components/ui/states";
import { usePage } from "@/lib/nav";
import { Shell } from "@/components/header";
import { Card } from "@/components/ui/card";
import { useMailT } from "./i18n";
import { MailApp } from "./mail-app";

export default function MailPage() {
  const { me, data } = usePage<{ mailbox: string | null; accountUrl: string | null }>();
  const t = useMailT();
  if (!data.mailbox) {
    return (
      <Shell user={me}>
        <PageHeader title="Mail" />
        <Card><EmptyState icon={Mail} title={t.page.noMailbox} hint={t.page.noMailboxHint} /></Card>
      </Shell>
    );
  }
  return (
    <Shell user={me} full>
      <MailApp accountUrl={data.accountUrl} />
    </Shell>
  );
}
