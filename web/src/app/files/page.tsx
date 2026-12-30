import { usePage } from "@/lib/nav";
import { Shell } from "@/components/header";
import { Card } from "@/components/ui/card";
import { useT } from "@/lib/i18n";
import { FilesPanel } from "./files-panel";

type Props = Parameters<typeof FilesPanel>[0];

export default function FilesPage() {
  const t = useT();
  const { me, data } = usePage<Props & { denied?: boolean }>();
  if (data.denied) {
    return (
      <Shell user={me}>
        <Card className="p-10 text-center">
          <p className="font-medium">{t.files.noAccess}</p>
          <p className="mt-1 text-sm text-muted-foreground">{t.files.noAccessHint}</p>
        </Card>
      </Shell>
    );
  }
  return (
    <Shell user={me}>
      <FilesPanel files={data.files} trash={data.trash} tokens={data.tokens} admin={data.admin} all={data.all} cdnUrl={data.cdnUrl}
        maxBytes={data.maxBytes} folders={data.folders ?? []} current={data.current ?? null} />
    </Shell>
  );
}
