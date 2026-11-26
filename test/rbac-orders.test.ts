import { describe, expect, it } from "vitest";
import request from "supertest";
import { loginAs, makeApp } from "./helpers.js";
import { hasPermission } from "../src/auth/permissions.js";

describe("permission matching", () => {
  it("supports global and namespace wildcards without crossing namespaces", () => {
    expect(hasPermission("admin", "anything:at:all")).toBe(true);
    expect(hasPermission("staff", "tickets:update")).toBe(true); // via tickets:*
    expect(hasPermission("staff", "users:manage")).toBe(false);
    expect(hasPermission("customer", "orders:read")).toBe(false);
    expect(hasPermission("customer", "orders:read:own")).toBe(true);
  });
});

describe("RBAC on routes", () => {
  it("401 when signed out, 403 when the role is missing a permission", async () => {
    const { app } = await makeApp();
    await request(app).get("/api/users").expect(401);
    const customer = await loginAs(app, "customer@example.com");
    await customer.agent.get("/api/users").expect(403);
    await customer.agent.get("/api/analytics/summary").expect(403);
    const staff = await loginAs(app, "staff@example.com");
    await staff.agent.get("/api/users").expect(200);
    await staff.agent.patch("/api/users/4").set("X-CSRF-Token", staff.csrf).send({ role: "admin" }).expect(403);
    await staff.agent.get("/api/audit").expect(403);
  });

  it("customers only see their own orders, and get 404 for anyone else's", async () => {
    const { app, db } = await makeApp();
    const { agent } = await loginAs(app, "customer@example.com");
    const res = await agent.get("/api/orders?limit=100").expect(200);
    const mine = db.prepare("SELECT COUNT(*) AS n FROM orders WHERE user_id = 3").get() as { n: number };
    expect(res.body.orders).toHaveLength(mine.n);
    expect(new Set(res.body.orders.map((o: { customer: string }) => o.customer))).toEqual(new Set(["Casey Customer"]));

    const other = db.prepare("SELECT id FROM orders WHERE user_id != 3 LIMIT 1").get() as { id: number };
    await agent.get(`/api/orders/${other.id}`).expect(404);
  });

  it("admins can change roles, which signs the target out; nobody can change themselves", async () => {
    const { app } = await makeApp();
    const target = await loginAs(app, "jordan@example.com");
    const admin = await loginAs(app, "admin@example.com");
    const res = await admin.agent.patch("/api/users/4").set("X-CSRF-Token", admin.csrf).send({ role: "staff" }).expect(200);
    expect(res.body.user.role).toBe("staff");
    await target.agent.get("/api/auth/me").expect(401);
    await admin.agent.patch("/api/users/1").set("X-CSRF-Token", admin.csrf).send({ role: "customer" }).expect(409);
  });

  it("treats LIKE wildcards in user search literally", async () => {
    const { app } = await makeApp();
    const { agent } = await loginAs(app, "admin@example.com");
    const all = await agent.get("/api/users?q=%25").expect(200);
    expect(all.body.users).toHaveLength(0);
    const one = await agent.get("/api/users?q=casey").expect(200);
    expect(one.body.users).toHaveLength(1);
  });
});

describe("orders", () => {
  it("computes the total from database prices and ignores nothing silently", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await loginAs(app, "customer@example.com");
    const res = await agent
      .post("/api/orders")
      .set("X-CSRF-Token", csrf)
      .send({ location: "Downtown", notes: "  no onions <b>please</b> ", items: [{ menuItemId: 1, qty: 2 }, { menuItemId: 7, qty: 1 }] })
      .expect(201);
    expect(res.body.order).toMatchObject({ status: "received", totalCents: 1150 * 2 + 395, notes: "no onions please" });
  });

  it("rejects unknown fields such as a client-supplied price", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await loginAs(app, "customer@example.com");
    const res = await agent
      .post("/api/orders")
      .set("X-CSRF-Token", csrf)
      .send({ location: "Downtown", items: [{ menuItemId: 1, qty: 1, priceCents: 1 }] });
    expect(res.status).toBe(400);
  });

  it("rejects unknown items and quantities that add up past the limit", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await loginAs(app, "customer@example.com");
    await agent.post("/api/orders").set("X-CSRF-Token", csrf).send({ location: "Downtown", items: [{ menuItemId: 999, qty: 1 }] }).expect(400);
    const res = await agent
      .post("/api/orders")
      .set("X-CSRF-Token", csrf)
      .send({ location: "Downtown", items: [{ menuItemId: 1, qty: 15 }, { menuItemId: 1, qty: 15 }] });
    expect(res.body.error.code).toBe("qty_too_large");
  });

  it("enforces the order status workflow", async () => {
    const { app } = await makeApp();
    const customer = await loginAs(app, "customer@example.com");
    const created = await customer.agent
      .post("/api/orders")
      .set("X-CSRF-Token", customer.csrf)
      .send({ location: "Airport", items: [{ menuItemId: 2, qty: 1 }] })
      .expect(201);
    const orderId = created.body.order.id;

    await customer.agent.patch(`/api/orders/${orderId}/status`).set("X-CSRF-Token", customer.csrf).send({ status: "preparing" }).expect(403);

    const staff = await loginAs(app, "staff@example.com");
    const skip = await staff.agent.patch(`/api/orders/${orderId}/status`).set("X-CSRF-Token", staff.csrf).send({ status: "completed" });
    expect(skip.status).toBe(409);
    expect(skip.body.error.details.allowed).toEqual(["preparing", "cancelled"]);
    await staff.agent.patch(`/api/orders/${orderId}/status`).set("X-CSRF-Token", staff.csrf).send({ status: "preparing" }).expect(200);
  });

  it("paginates with a keyset cursor", async () => {
    const { app } = await makeApp();
    const { agent } = await loginAs(app, "staff@example.com");
    const p1 = await agent.get("/api/orders?limit=10").expect(200);
    expect(p1.body.orders).toHaveLength(10);
    const p2 = await agent.get(`/api/orders?limit=10&before=${p1.body.nextBefore}`).expect(200);
    expect(p2.body.orders[0].id).toBeLessThan(p1.body.orders.at(-1).id);
  });

  it("returns analytics cards for staff", async () => {
    const { app } = await makeApp();
    const { agent } = await loginAs(app, "staff@example.com");
    const res = await agent.get("/api/analytics/summary").expect(200);
    expect(res.body.cards.revenue7dCents).toBeGreaterThan(0);
    expect(res.body.cards.openTickets).toBe(2);
    expect(res.body.byDay.length).toBeGreaterThan(0);
  });
});
