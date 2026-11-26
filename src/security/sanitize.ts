import { z } from "zod";

// C0/C1 control characters except tab and newline.
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
// Zero-width and bidirectional-override characters (used for spoofing / "Trojan Source").
const INVISIBLE = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const TAGS = /<\/?[a-z][^>]*>/gi;

/**
 * Normalises free text before it is stored. Output is still treated as
 * untrusted: clients render it as text, never as HTML.
 */
export function cleanText(input: string, { multiline = false } = {}): string {
  let s = input.normalize("NFC").replace(CONTROL, "").replace(INVISIBLE, "").replace(TAGS, "");
  s = multiline ? s.replace(/\r\n?/g, "\n").replace(/\n{3,}/g, "\n\n") : s.replace(/\s+/g, " ");
  return s.trim();
}

/** Zod helper: a trimmed, sanitised string with length limits applied after cleaning. */
export const text = (max: number, { min = 1, multiline = false } = {}) =>
  z
    .string()
    .max(max * 4) // cheap upper bound before doing any work
    .transform((s) => cleanText(s, { multiline }))
    .pipe(z.string().min(min).max(max));

export const id = z.coerce.number().int().positive().max(2 ** 31);
