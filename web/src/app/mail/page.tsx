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
        <Card className="mx-auto max-w-lg p-10 text-center">
          <p className="font-medium">{t.page.noMailbox}</p>
          <p className="mt-1 text-sm text-muted-foreground">{t.page.noMailboxHint}</p>
        </Card>
      </Shell>
    );
  }
  return (
    <Shell user={me} full>
      <MailApp accountUrl={data.accountUrl} />
    </Shell>
  );
}
