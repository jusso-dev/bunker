import { randomUUID } from "node:crypto";
import { database, transaction } from "../src/lib/db";
import * as S from "../src/lib/schemas";
import { passwordHashAsync } from "../src/lib/security";
const [rawEmail, rawOrg, rawTenant] = process.argv.slice(2);
const email = rawEmail?.trim() ?? "";
const organizationName = rawOrg?.trim() ?? "";
const tenantName = rawTenant?.trim() ?? "";
// Read password from stdin, never command arguments, logs, or source control.
let password = "";
for await (const chunk of process.stdin) password += chunk;
password = password.replace(/\r?\n$/, "");
if (
  !S.login.shape.email.safeParse(email).success ||
  !organizationName ||
  !tenantName ||
  password.length < 14 ||
  password.length > 256
)
  throw new Error(
    "Usage: bootstrap EMAIL ORGANIZATION TENANT; provide a valid email and 14–256 character password on stdin",
  );
const hashedPassword = await passwordHashAsync(password);
await transaction(async (db) => {
  await db.query("SELECT pg_advisory_xact_lock(726032)");
  if ((await db.query("SELECT 1 FROM users LIMIT 1")).rowCount)
    throw new Error(
      "Already bootstrapped. Use tenant membership administration.",
    );
  const organization = randomUUID(),
    tenant = randomUUID(),
    user = randomUUID();
  await db.query("INSERT INTO organizations VALUES($1,$2)", [
    organization,
    organizationName,
  ]);
  await db.query("INSERT INTO tenants VALUES($1,$2,$3)", [
    tenant,
    organization,
    tenantName,
  ]);
  await db.query("INSERT INTO users VALUES($1,$2,$3)", [
    user,
    email.toLowerCase(),
    hashedPassword,
  ]);
  await db.query("INSERT INTO memberships VALUES($1,$2,'admin')", [
    tenant,
    user,
  ]);
});
await database().end();
console.log("Initial administrator and tenant created.");
