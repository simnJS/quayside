// Équivalents de next/link et next/navigation pour React Router : les composants gardent la même écriture
import { forwardRef, type ComponentProps } from "react";
import { Link as RouterLink, useLoaderData, useLocation, useNavigate, useRevalidator } from "react-router";
import type { Page } from "./api";

type LinkProps = Omit<ComponentProps<typeof RouterLink>, "to"> & { href: string };

export const Link = forwardRef<HTMLAnchorElement, LinkProps>(function Link({ href, ...props }, ref) {
  return <RouterLink ref={ref} to={href} {...props} />;
});

/** `router.refresh()` relance le loader de la page (comme revalidatePath), `router.push()` navigue */
export function useRouter() {
  const navigate = useNavigate();
  const { revalidate } = useRevalidator();
  return { refresh: () => void revalidate(), push: (href: string) => void navigate(href) };
}

export function usePathname() {
  return useLocation().pathname;
}

/** Données de la page courante (props que passait le server component) */
export function usePage<T>() {
  return useLoaderData() as Page<T>;
}
