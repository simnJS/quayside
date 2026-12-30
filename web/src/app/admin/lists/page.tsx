import { usePage } from "@/lib/nav";
import { ListPanel, type IdList } from "./lists-panel";

/** ID lists kept in the stacks' .env, declared in the host agent's configuration */
export default function ListsPage() {
  const { data } = usePage<{ lists: IdList[] }>();
  return (
    <div className="grid gap-6">
      {data.lists.map((l) => <ListPanel key={l.id} list={l} />)}
    </div>
  );
}
