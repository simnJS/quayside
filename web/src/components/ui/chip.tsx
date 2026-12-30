import { X } from "lucide-react";
import { cn } from "@/lib/utils";
import { Avatar } from "./avatar";

/** Someone or something in a list, that can be taken out of it */
export function Chip({ children, title, invalid, onRemove, removeLabel, disabled, className }: {
  children: React.ReactNode; title?: string; invalid?: boolean; onRemove?: () => void; removeLabel?: string; disabled?: boolean; className?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-7 max-w-full items-center gap-1.5 rounded-md border bg-card pl-2 text-sm pointer-coarse:h-10 [&>svg]:size-3.5 [&>svg]:shrink-0",
        !onRemove && "pr-2", invalid && "border-destructive/50 bg-destructive-soft text-destructive-text", className,
      )}
    >
      {children}
      {onRemove && (
        <button
          type="button" aria-label={removeLabel} disabled={disabled} onClick={onRemove}
          className="hit grid h-full w-6 shrink-0 place-items-center rounded-r-md text-muted-foreground outline-offset-[-2px] hover:text-destructive-text disabled:opacity-50 pointer-coarse:w-10"
        >
          <X className="size-3.5" />
        </button>
      )}
    </span>
  );
}

export function PersonChip({ name, avatar, id, children, className, ...props }: Omit<React.ComponentProps<typeof Chip>, "children"> & { name: string; avatar?: string | null; id?: string; children?: React.ReactNode }) {
  return (
    <Chip className={cn("pl-1", className)} {...props}>
      <Avatar src={avatar} name={name} id={id} className="size-5 text-[10px]" />
      <span className="truncate">{name}</span>
      {children}
    </Chip>
  );
}
