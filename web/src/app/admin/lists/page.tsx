import { PageHeader } from "@/components/page-header";
import { useT } from "@/lib/i18n";
import { usePage } from "@/lib/nav";
import { ListPanel, type IdList } from "./lists-panel";

/** ID lists kept in the stacks' .env, declared in the host agent's configuration */
export default function ListsPage() {
  const t = useT().lists;
  const { data } = usePage<{ lists: IdList[] }>();
  return (
    <>
      <PageHeader title={t.title} description={t.description} />
      <div className="grid gap-4">
        {data.lists.map((l) => <ListPanel key={l.id} list={l} />)}
      </div>
    </>
  );
}
