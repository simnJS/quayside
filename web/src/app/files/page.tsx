import { usePage } from "@/lib/nav";
import { FolderLock } from "lucide-react";
import { Shell } from "@/components/header";
import { PageHeader } from "@/components/page-header";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/states";
import { useT } from "@/lib/i18n";
import { FilesPanel } from "./files-panel";

type Props = Parameters<typeof FilesPanel>[0];

export default function FilesPage() {
  const t = useT();
  const { me, data } = usePage<Props & { denied?: boolean }>();
  if (data.denied) {
    return (
      <Shell user={me}>
        <PageHeader title={t.files.title} />
        <Card><EmptyState icon={FolderLock} title={t.files.noAccess} hint={t.files.noAccessHint} /></Card>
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
