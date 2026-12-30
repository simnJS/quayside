import { cn } from "@/lib/utils";

export function Card({ className, ...props }: React.ComponentProps<"div">) {
  return <div className={cn("min-w-0 rounded-xl border bg-card", className)} {...props} />;
}

/** Card with a title, and on the right what acts on the whole card */
export function Section({ title, description, actions, className, children }: {
  title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; className?: string; children: React.ReactNode;
}) {
  return (
    <Card className="overflow-hidden">
      <div className={cn("flex flex-wrap justify-between gap-x-4 gap-y-3 px-4 py-3.5 sm:px-5", description ? "items-start" : "items-center")}>
        <div className="min-w-0">
          <h2 className="text-sm font-semibold">{title}</h2>
          {description && <p className="mt-0.5 max-w-prose text-sm text-muted-foreground">{description}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      <div className={className}>{children}</div>
    </Card>
  );
}
