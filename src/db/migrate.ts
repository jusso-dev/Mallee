import "dotenv/config";
import { drizzle } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";

async function main() {
  const url = process.env.DATABASE_URL ?? "postgres://mallee:mallee@localhost:5432/mallee";
  const pool = new Pool({ connectionString: url, max: 1 });
  const db = drizzle(pool);
  console.log("Running migrations against", url.replace(/:[^:@]*@/, ":***@"));
  await migrate(db, { migrationsFolder: "./src/db/migrations" });
  await pool.end();
  console.log("Migrations complete.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
