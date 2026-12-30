import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const DISCORD_ID = /^\d{15,21}$/;

/** One of twelve hues, always the same for the same text (services, accounts, senders without a picture) */
export function hue(key: string) {
  let h = 0x811c9dc5;
  for (const c of key.toLowerCase()) h = Math.imul(h ^ c.codePointAt(0)!, 0x01000193);
  h ^= h >>> 15;
  return ((h >>> 0) % 12) * 30 + 10;
}
