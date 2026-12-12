const test = require("node:test");
const assert = require("node:assert/strict");
const { diffBehavior } = require("../dist/index.js");

test("TS/JS: silent on safe refactor", async () => {
  const b = "app.post('/api/orders', requireAuth, async (req, res) => { await db.orders.create({ data: req.body }); });";
  const a = "app.post('/api/orders', requireAuth, async (req, res) => { const p = req.body; await db.orders.create({ data: p }); });";
  assert.equal((await diffBehavior(b, a, "orders.ts")).length, 0);
});

test("TS/JS: detects router.use(requireAuth) removal", async () => {
  const b = "router.use(requireAuth); router.post('/api/admin', async (req, res) => {});";
  const a = "router.post('/api/admin', async (req, res) => {});";
  const d = await diffBehavior(b, a, "admin.ts");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("TS/JS: detects Next.js App Router auth removal", async () => {
  const b = "export async function POST(req) { const s = await getServerSession(); return Response.json({ ok: true }); }";
  const a = "export async function POST(req) { return Response.json({ ok: true }); }";
  const d = await diffBehavior(b, a, "route.ts");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("TS/JS: detects NestJS @UseGuards removal", async () => {
  const b = "@Controller('billing') @UseGuards(AdminGuard) export class C { @Post('refund') refund() {} }";
  const a = "@Controller('billing') export class C { @Post('refund') refund() {} }";
  const d = await diffBehavior(b, a, "billing.controller.ts");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("TS/JS: detects tRPC protectedProcedure downgrade", async () => {
  const b = "export const r = { del: protectedProcedure.mutation(async () => {}) };";
  const a = "export const r = { del: publicProcedure.mutation(async () => {}) };";
  const d = await diffBehavior(b, a, "router.ts");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("Java: detects Spring @PreAuthorize removal and deleteById sink", async () => {
  const b = "public class BillingController { @PreAuthorize(\"hasRole('ADMIN')\") @PostMapping(\"/refund\") public void refund() {} }";
  const a = "public class BillingController { @PostMapping(\"/refund\") public void refund() { userRepo.deleteById(1L); } }";
  const d = await diffBehavior(b, a, "BillingController.java");
  assert.equal(d.length, 2);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
  assert.equal(d[1].type, "NEW_SENSITIVE_SINK");
});

test("C# / .NET: detects [Authorize] removal and ExecuteDelete sink", async () => {
  const b = "public class BillingController { [Authorize] [HttpPost(\"refund\")] public void Refund() {} }";
  const a = "public class BillingController { [HttpPost(\"refund\")] public void Refund() { db.Users.ExecuteDelete(); } }";
  const d = await diffBehavior(b, a, "BillingController.cs");
  assert.equal(d.length, 2);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
  assert.equal(d[1].type, "NEW_SENSITIVE_SINK");
});

test("Go: detects Gin RequireAdmin middleware removal", async () => {
  const b = "func Register(r *gin.Engine) { r.POST(\"/refund\", RequireAdmin, refundHandler) }";
  const a = "func Register(r *gin.Engine) { r.POST(\"/refund\", refundHandler) }";
  const d = await diffBehavior(b, a, "billing.go");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("Rust: detects Actix RequireAdmin extractor removal", async () => {
  const b = "#[post(\"/refund\")] async fn refund(admin: RequireAdmin) {}";
  const a = "#[post(\"/refund\")] async fn refund() {}";
  const d = await diffBehavior(b, a, "billing.rs");
  assert.equal(d.length, 1);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
});

test("Python: detects FastAPI Depends(require_admin) removal and delete sink", async () => {
  const b = "@router.post(\"/refund\")\nasync def refund(user = Depends(require_admin)):\n    pass";
  const a = "@router.post(\"/refund\")\nasync def refund():\n    await db.delete()";
  const d = await diffBehavior(b, a, "billing.py");
  assert.equal(d.length, 2);
  assert.equal(d[0].type, "AUTH_GUARD_REMOVED");
  assert.equal(d[1].type, "NEW_SENSITIVE_SINK");
});
