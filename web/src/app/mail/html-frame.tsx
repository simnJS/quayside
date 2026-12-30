// Corps HTML d'un message : nettoyé (DOMParser), affiché dans une iframe sandbox sans script, sous une CSP qui
// bloque les images distantes tant qu'on ne les autorise pas (pixels espions). Les images intégrées (cid:) passent
// par le proxy du hub.
import { useEffect, useMemo, useRef, useState } from "react";

const DROP = "script,iframe,frame,frameset,object,embed,applet,form,input,button,select,textarea,meta,base,link,noscript,template,portal";

export type Sanitized = { html: string; blocked: number };

// Fond blanc : les mails sont pensés pour un fond clair, quel que soit le thème du hub
const FRAME_CSS = `html{color-scheme:light}body{margin:0;padding:16px;background:#fff;color:#1a1a1a;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;overflow-wrap:anywhere}
img{max-width:100%;height:auto}table{max-width:100%}pre{white-space:pre-wrap}blockquote{margin:0 0 0 .6em;padding-left:.8em;border-left:3px solid #ddd;color:#555}a{color:#4f46e5}
img[data-blocked-src]{display:inline-block;min-width:24px;min-height:24px;max-width:100%;background:#f1f1f4;border:1px dashed #ccd;border-radius:4px;font-size:0}`;

/** Nettoyage hors document (DOMParser n'exécute rien), puis document complet de l'iframe : la CSP et le style sont
 * posés par le DOM en tête de <head>, jamais par remplacement de texte que le contenu du mail pourrait détourner */
export function sanitize(html: string, cids: Record<string, string>, allowRemote: boolean): Sanitized {
  const doc = new DOMParser().parseFromString(html, "text/html");
  doc.querySelectorAll(DROP).forEach((n) => n.remove());
  const comments = doc.createTreeWalker(doc, NodeFilter.SHOW_COMMENT);
  const dropped: Node[] = [];
  while (comments.nextNode()) dropped.push(comments.currentNode);
  dropped.forEach((n) => n.parentNode?.removeChild(n));
  let blocked = 0;
  for (const el of Array.from(doc.querySelectorAll("*"))) {
    for (const attr of Array.from(el.attributes)) {
      const name = attr.name.toLowerCase();
      const value = attr.value.trim();
      if (name.startsWith("on") || name === "srcdoc" || name === "formaction" || name === "ping") {
        el.removeAttribute(attr.name);
      } else if (["href", "src", "action", "background", "poster", "xlink:href"].includes(name) && /^\s*(javascript|vbscript|data:text)/i.test(value)) {
        el.removeAttribute(attr.name);
      }
    }
    if (el instanceof HTMLAnchorElement) {
      el.target = "_blank";
      el.rel = "noopener noreferrer nofollow";
    }
    if (el instanceof HTMLImageElement || el.tagName === "SOURCE") {
      for (const a of ["src", "srcset"]) {
        const v = el.getAttribute(a);
        if (!v) continue;
        if (/^cid:/i.test(v)) {
          const url = cids[v.slice(4).replace(/^<|>$/g, "").toLowerCase()];
          if (url) el.setAttribute(a, url);
          else el.removeAttribute(a);
        } else if (/^https?:/i.test(v) && !allowRemote) {
          el.setAttribute(`data-blocked-${a}`, v);
          el.removeAttribute(a);
          blocked++;
        }
      }
    }
  }
  // Images de fond en style (url(...) distante) : comptées comme bloquées (la CSP les arrête)
  if (!allowRemote) {
    const css = (doc.documentElement.innerHTML.match(/url\(\s*['"]?https?:/gi) ?? []).length;
    blocked += css;
  }
  const img = allowRemote ? "img-src * data: blob:" : "img-src 'self' data: blob:";
  const meta = doc.createElement("meta");
  meta.httpEquiv = "Content-Security-Policy";
  meta.content = `default-src 'none'; ${img}; style-src 'unsafe-inline'; font-src data:; media-src 'self'`;
  const base = doc.createElement("base");
  base.target = "_blank";
  const style = doc.createElement("style");
  style.textContent = FRAME_CSS;
  doc.head.prepend(meta, base, style);
  return { html: `<!doctype html>${doc.documentElement.outerHTML}`, blocked };
}

export function HtmlFrame({ html, cids, allowRemote, onBlocked, title }: {
  html: string;
  cids: Record<string, string>;
  allowRemote: boolean;
  onBlocked?: (n: number) => void;
  title: string;
}) {
  const ref = useRef<HTMLIFrameElement>(null);
  const [height, setHeight] = useState(120);
  const clean = useMemo(() => sanitize(html, cids, allowRemote), [html, cids, allowRemote]);
  const srcDoc = clean.html;

  useEffect(() => onBlocked?.(clean.blocked), [clean.blocked, onBlocked]);

  useEffect(() => {
    const frame = ref.current;
    if (!frame) return;
    let observer: ResizeObserver | null = null;
    const measure = () => {
      const doc = frame.contentDocument;
      if (!doc?.documentElement) return;
      setHeight(Math.min(Math.max(doc.documentElement.scrollHeight, 60), 40_000));
    };
    const onLoad = () => {
      measure();
      const doc = frame.contentDocument;
      if (doc?.body) {
        observer = new ResizeObserver(measure);
        observer.observe(doc.body);
        doc.querySelectorAll("img").forEach((i) => i.addEventListener("load", measure));
      }
    };
    frame.addEventListener("load", onLoad);
    return () => {
      frame.removeEventListener("load", onLoad);
      observer?.disconnect();
    };
  }, [srcDoc]);

  return (
    <iframe
      ref={ref}
      title={title}
      srcDoc={srcDoc}
      // Pas de allow-scripts : le contenu ne s'exécute jamais (allow-same-origin sert seulement à mesurer la hauteur)
      sandbox="allow-same-origin allow-popups allow-popups-to-escape-sandbox"
      referrerPolicy="no-referrer"
      className="block w-full rounded-lg border bg-white"
      style={{ height }}
    />
  );
}
