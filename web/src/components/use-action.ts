import { useTransition } from "react";
import { toast } from "sonner";
import type { ActionResult } from "@/lib/types";

/** Lance une server action et affiche le résultat en toast. */
export function useAction() {
  const [pending, start] = useTransition();
  const run = (fn: () => Promise<ActionResult>, onDone?: (r: ActionResult) => void) =>
    start(async () => {
      // Server unreachable: said like any other failure, the page stays
      const r = await fn().catch((e: Error): ActionResult => ({ ok: false, message: e.message }));
      if (r.ok) toast.success(r.message);
      else toast.error(r.message);
      onDone?.(r);
    });
  return { pending, run };
}
