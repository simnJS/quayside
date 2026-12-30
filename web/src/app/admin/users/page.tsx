import { usePage } from "@/lib/nav";
import { UsersPanel } from "./users-panel";

type Props = Parameters<typeof UsersPanel>[0];

export default function UsersPage() {
  const { data } = usePage<Props>();
  return <UsersPanel apps={data.apps} users={data.users} passwords={data.passwords} />;
}
