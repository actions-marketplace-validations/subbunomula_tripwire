const test = require("node:test");
const assert = require("node:assert/strict");
const { diffBehavior } = require("../dist/index.js");

test("silent on safe refactor", () => {
  const b = "app.post('/api/orders', requireAuth, async (req, res) => { await db.orders.create({ data: req.body }); });";
  const a = "app.post('/api/orders', requireAuth, async (req, res) => { const p = req.body; await db.orders.create({ data: p }); });";
  assert.equal(diffBehavior(b, a).length, 0);
});

test("detects Express removed auth guard and new delete sink", () => {
  const b = "app.post('/api/billing/refund', requireAdmin, async (req, res) => { await stripe.refunds.create(); });";
  const a = "app.post('/api/billing/refund', async (req, res) => { await stripe.refunds.create(); await db.users.delete(); });";
  const d = diffBehavior(b, a);
  assert.equal(d.length, 2);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
  assert.equal(d[1].type, "NEW_SENSITIVE_SINK");
});

test("detects Next.js App Router auth removal", () => {
  const b = "export async function POST(req) { const s = await getServerSession(); return Response.json({ ok: true }); }";
  const a = "export async function POST(req) { return Response.json({ ok: true }); }";
  const d = diffBehavior(b, a);
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("detects NestJS @UseGuards removal", () => {
  const b = "@Controller('billing') @UseGuards(AdminGuard) export class C { @Post('refund') refund() {} }";
  const a = "@Controller('billing') export class C { @Post('refund') refund() {} }";
  const d = diffBehavior(b, a);
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("detects tRPC protectedProcedure downgraded to publicProcedure", () => {
  const b = "export const r = { del: protectedProcedure.mutation(async () => {}) };";
  const a = "export const r = { del: publicProcedure.mutation(async () => {}) };";
  const d = diffBehavior(b, a);
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("supports custom auth guards and sinks via config", () => {
  const cfg = { customAuthGuards: ["withTenantScope"], customSinks: ["billing.voidInvoice"], ignorePaths: [] };
  const b = "app.post('/api/void', withTenantScope, async () => {});";
  const a = "app.post('/api/void', async () => { await billing.voidInvoice(); });";
  assert.equal(diffBehavior(b, a, cfg).length, 2);
});
