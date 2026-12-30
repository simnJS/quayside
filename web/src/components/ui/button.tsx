import { cva, type VariantProps } from "class-variance-authority";
import { Loader2, Plus } from "lucide-react";
import { cn } from "@/lib/utils";
import { Tooltip } from "./tooltip";

export const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md text-sm font-medium whitespace-nowrap transition-colors select-none disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/90",
        outline: "border border-input bg-card hover:bg-muted",
        secondary: "bg-muted hover:bg-border/70",
        ghost: "text-muted-foreground hover:bg-muted hover:text-foreground",
        destructive: "bg-destructive text-white hover:bg-destructive/90",
        discord: "bg-[#5865F2] text-white hover:bg-[#4752C4]",
      },
      size: {
        default: "h-9 px-3.5 pointer-coarse:h-10",
        sm: "h-8 px-2.5 pointer-coarse:h-10 pointer-coarse:px-3",
        lg: "h-11 px-5",
        icon: "size-8 pointer-coarse:size-10",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

type ButtonProps = React.ComponentProps<"button"> & VariantProps<typeof buttonVariants>;

/** `loading`: the button keeps its width and its label, the spinner takes the place of the icon */
export function Button({ className, variant, size, loading, disabled, children, ...props }: ButtonProps & { loading?: boolean }) {
  return (
    <button
      className={cn(buttonVariants({ variant, size }), loading && "[&>svg:not(.animate-spin)]:hidden", className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading && <Loader2 className="animate-spin" />}
      {children}
    </button>
  );
}

/** Small "+ Add" at the end of a list of chips */
export function AddButton({ children, className, ...props }: React.ComponentProps<"button">) {
  return (
    <Button type="button" variant="ghost" size="sm" className={cn("h-7 border border-dashed border-input px-2 pointer-coarse:h-10", className)} {...props}>
      <Plus /> {children}
    </Button>
  );
}

/** Button without a visible text: its label is both read out and shown on hover and focus */
export function IconButton({ label, hint, variant = "ghost", size = "icon", ...props }: ButtonProps & { label: string; hint?: string; loading?: boolean }) {
  return (
    <Tooltip text={hint ?? label}>
      <Button type="button" variant={variant} size={size} aria-label={label} {...props} />
    </Tooltip>
  );
}
