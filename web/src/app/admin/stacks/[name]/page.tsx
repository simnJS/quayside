import { usePage } from "@/lib/nav";
import type { StackDetail } from "@/lib/types";
import { StackView } from "./stack-view";

// Stack inconnue : le serveur répond 404 (page « This page could not be found. »)
export default function StackPage() {
  const { data } = usePage<{ stack: StackDetail }>();
  return <StackView key={data.stack.name} stack={data.stack} />;
}
