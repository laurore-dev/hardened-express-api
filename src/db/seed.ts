import type { DB } from "./index.js";
import { transaction } from "./index.js";
import { hashPassword } from "../auth/passwords.js";

/**
 * Fictional demo data only. All emails use the reserved example.com domain.
 * Runs once, on an empty database, and never in production (see config.ts).
 */
export const DEMO_USERS = [
  { email: "admin@example.com", name: "Avery Admin", role: "admin" },
  { email: "staff@example.com", name: "Sam Staff", role: "staff" },
  { email: "customer@example.com", name: "Casey Customer", role: "customer" },
  { email: "jordan@example.com", name: "Jordan Rivera", role: "customer" },
  { email: "taylor@example.com", name: "Taylor Kim", role: "customer" },
] as const;

const MENU = [
  ["Carne Asada Tacos", "Tacos", 1150, "tacos-asada.svg"],
  ["Al Pastor Tacos", "Tacos", 1095, "tacos-pastor.svg"],
  ["Veggie Tacos", "Tacos", 995, "tacos-veggie.svg"],
  ["Chicken Burrito", "Burritos", 1295, "burrito.svg"],
  ["Loaded Nachos", "Sides", 895, "nachos.svg"],
  ["Elote", "Sides", 550, "elote.svg"],
  ["Horchata", "Drinks", 395, "horchata.svg"],
  ["Catering Tray (12)", "Catering", 8900, "catering.svg"],
] as const;

const LOCATIONS = ["Downtown", "Northside", "Airport"];

export async function seedDemoData(db: DB, demoPassword: string): Promise<boolean> {
  const { n } = db.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number };
  if (n > 0) return false;

  const hash = await hashPassword(demoPassword);

  transaction(db, () => {
    const insUser = db.prepare("INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)");
    for (const u of DEMO_USERS) insUser.run(u.email, u.name, u.role, hash);

    const insMenu = db.prepare("INSERT INTO menu_items (name, category, price_cents, image) VALUES (?, ?, ?, ?)");
    for (const m of MENU) insMenu.run(...m);

    // Deterministic pseudo-random so screenshots and tests are stable.
    let seed = 42;
    const rand = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);

    const insOrder = db.prepare(
      "INSERT INTO orders (user_id, status, location, notes, total_cents, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    );
    const insItem = db.prepare(
      "INSERT INTO order_items (order_id, menu_item_id, qty, unit_price_cents) VALUES (?, ?, ?, ?)",
    );
    const statuses = ["completed", "completed", "completed", "ready", "preparing", "received", "cancelled"];
    const customerIds = [3, 4, 5];

    // Oldest first, so ids grow with time like real data.
    for (let i = 35; i >= 0; i--) {
      const daysAgo = Math.floor(i / 5);
      const at = new Date(Date.now() - daysAgo * 86_400_000 - Math.floor(rand() * 8) * 3_600_000).toISOString();
      const status = daysAgo === 0 ? statuses[3 + (i % 4)]! : statuses[Math.floor(rand() * 4) % 3]!;
      const lines = new Map<number, number>();
      const count = 1 + Math.floor(rand() * 3);
      for (let j = 0; j < count; j++) lines.set(1 + Math.floor(rand() * 7), 1 + Math.floor(rand() * 3));
      let total = 0;
      for (const [id, qty] of lines) total += MENU[id - 1]![2] * qty;

      const { lastInsertRowid } = insOrder.run(
        customerIds[i % 3]!,
        status,
        LOCATIONS[i % 3]!,
        i % 6 === 0 ? "Extra salsa, please" : "",
        total,
        at,
        at,
      );
      for (const [id, qty] of lines) insItem.run(lastInsertRowid, id, qty, MENU[id - 1]![2]);
    }

    const insTicket = db.prepare("INSERT INTO tickets (user_id, subject, status) VALUES (?, ?, ?)");
    const insMsg = db.prepare("INSERT INTO messages (ticket_id, user_id, body) VALUES (?, ?, ?)");
    const t1 = insTicket.run(3, "Order arrived without salsa", "open").lastInsertRowid;
    insMsg.run(t1, 3, "Hi! My order came without the salsa I asked for.");
    insMsg.run(t1, 2, "Sorry about that! I've added a credit to your account.");
    const t2 = insTicket.run(4, "Catering for 30 people next Friday?", "open").lastInsertRowid;
    insMsg.run(t2, 4, "Can you do catering for about 30 people next Friday at noon?");
    const t3 = insTicket.run(5, "Update my pickup location", "closed").lastInsertRowid;
    insMsg.run(t3, 5, "Please switch my pickup to Northside.");
    insMsg.run(t3, 2, "Done. See you there!");
  });

  return true;
}
