import { useTransition } from "react";
import { toast } from "sonner";
import type { ActionResult } from "@/lib/types";

/** Lance une server action et affiche le résultat en toast. */
export function useAction() {
  const [pending, start] = useTransition();
  const run = (fn: () => Promise<ActionResult>, onDone?: (r: ActionResult) => void) =>
    start(async () => {
      const r = await fn();
      if (r.ok) toast.success(r.message);
      else toast.error(r.message);
      onDone?.(r);
    });
  return { pending, run };
}
