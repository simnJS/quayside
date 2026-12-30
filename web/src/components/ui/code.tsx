import { useMemo } from "react";
import { cn } from "@/lib/utils";

/** Logs, command output, code: the same surface and size everywhere */
export const codeClass = "bg-code font-mono text-xs leading-5";

const KEYWORD = /^(true|false|null|yes|no|on|off|~|-?\d[\d._]*)$/i;

/** A YAML value: a string in quotes, a number or a keyword, plain text otherwise */
function value(text: string) {
  const bare = text.trim();
  if (/^(".*"|'.*')$/.test(bare)) return <span className="text-code-string">{text}</span>;
  if (KEYWORD.test(bare)) return <span className="text-code-number">{text}</span>;
  return text;
}

/** One line of YAML in colours; enough for a compose.yaml, not a parser */
function yamlLine(line: string) {
  const comment = /(^|\s)#.*$/.exec(line);
  const code = comment ? line.slice(0, comment.index) : line;
  const m = /^(\s*(?:- +)?)([^\s:#"'][^:#]*?|"[^"]*"|'[^']*')(:)(?=\s|$)(.*)$/.exec(code);
  const item = m ? null : /^(\s*- +)(.*)$/.exec(code);
  return (
    <>
      {m ? <>{m[1]}<span className="text-code-key">{m[2]}</span>{m[3]}{value(m[4])}</> : item ? <>{item[1]}{value(item[2])}</> : code}
      {comment && <span className="text-muted-foreground">{comment[0]}</span>}
    </>
  );
}

/**
 * Text editor for YAML: line numbers and colours behind a real text field, which keeps undo, selection and screen readers.
 * Tab indents (Escape first, then Tab, to leave the field), Ctrl or Cmd+S saves.
 */
export function CodeEditor({ value: text, onChange, onSave, readOnly, label, id, className }: {
  value: string; onChange: (v: string) => void; onSave?: () => void; readOnly?: boolean; label?: string; id?: string; className?: string;
}) {
  const lines = useMemo(() => text.split("\n").map((l, i) => <div key={i} className="min-h-[1lh]">{yamlLine(l)}</div>), [text]);
  return (
    <div className={cn(codeClass, "overflow-auto overscroll-contain has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-ring pointer-coarse:text-base pointer-coarse:leading-6", className)}>
      <div className="flex min-h-full w-max min-w-full">
        <div aria-hidden className="sticky left-0 z-10 shrink-0 bg-code py-3 pr-3 pl-4 text-right text-muted-foreground/70 tabular-nums select-none">
          {lines.map((_, i) => <div key={i}>{i + 1}</div>)}
        </div>
        <div className="relative flex-1">
          <pre aria-hidden className="min-h-full py-3 pr-6">{lines}</pre>
          <textarea
            id={id} aria-label={label} value={text} readOnly={readOnly} spellCheck={false} autoCapitalize="none" autoComplete="off" wrap="off"
            onChange={(e) => onChange(e.target.value)}
            onKeyDown={(e) => {
              const el = e.currentTarget;
              if (e.key === "Escape") el.dataset.leave = "1";
              else if (e.key === "Tab" && !e.shiftKey && !readOnly && !el.dataset.leave) {
                e.preventDefault();
                // The one way to insert text that the browser's undo knows about
                document.execCommand("insertText", false, "  ");
              } else delete el.dataset.leave;
              if ((e.metaKey || e.ctrlKey) && e.key === "s" && onSave) {
                e.preventDefault();
                onSave();
              }
            }}
            className="absolute inset-0 size-full resize-none overflow-hidden bg-transparent py-3 pr-6 whitespace-pre text-transparent caret-foreground outline-none"
          />
        </div>
      </div>
    </div>
  );
}
