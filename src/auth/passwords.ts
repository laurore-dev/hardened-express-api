import bcrypt from "bcryptjs";

const COST = process.env.NODE_ENV === "test" ? 4 : 12;

// Compared against when the email is unknown, so a login for a missing user
// costs the same time as one for a real user (no account enumeration by timing).
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password-placeholder", COST);

export function hashPassword(plain: string): Promise<string> {
  return bcrypt.hash(plain, COST);
}

export async function verifyPassword(plain: string, hash: string | null | undefined): Promise<boolean> {
  const ok = await bcrypt.compare(plain, hash ?? DUMMY_HASH);
  return Boolean(hash) && ok;
}
