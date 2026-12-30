import { usePage } from "@/lib/nav";
import type { Stack } from "@/lib/types";
import { StacksPanel } from "./stacks-panel";

export default function StacksPage() {
  const { data } = usePage<{ stacks: Stack[] }>();
  return <StacksPanel stacks={data.stacks} />;
}
