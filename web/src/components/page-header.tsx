import { ArrowLeft } from "lucide-react";
import { Link } from "@/lib/nav";

/** Top of every page: what it is, one line about it, and its main action. Always at the same place, at the same height. */
export function PageHeader({ title, description, actions, back }: {
  title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode;
  /** Page above this one */
  back?: { href: string; label: string };
}) {
  return (
    <header className="mb-5 sm:mb-6">
      {back && (
        <Link href={back.href} className="-ml-1 mb-2 inline-flex h-7 items-center gap-1.5 rounded-sm px-1 text-sm text-muted-foreground hover:text-foreground pointer-coarse:h-10">
          <ArrowLeft className="size-4" /> {back.label}
        </Link>
      )}
      <div className="flex min-h-9 flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-72">
          <h1 className="text-xl font-semibold tracking-tight break-words">{title}</h1>
          {description && <div className="mt-1 max-w-prose text-sm text-pretty text-muted-foreground">{description}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}
