import * as T from "@radix-ui/react-tooltip";

export const TooltipProvider = T.Provider;

/** Label of an icon, or a detail too long for its place; never the only way to learn something on a touch screen */
export function Tooltip({ text, children, side }: { text: React.ReactNode; children: React.ReactNode; side?: "top" | "right" | "bottom" }) {
  if (!text) return children;
  return (
    <T.Root>
      <T.Trigger asChild>{children}</T.Trigger>
      <T.Portal>
        <T.Content
          side={side ?? "bottom"} sideOffset={6} collisionPadding={8}
          className="pointer-events-none z-[70] max-w-72 rounded-sm bg-foreground px-2 py-1 text-xs text-background data-[state=delayed-open]:animate-pop"
        >
          {text}
        </T.Content>
      </T.Portal>
    </T.Root>
  );
}
