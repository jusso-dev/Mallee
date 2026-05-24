import "dotenv/config";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "./schema";

const connectionString =
  process.env.DATABASE_URL ?? "postgres://mallee:mallee@localhost:5432/mallee";

declare global {
  // eslint-disable-next-line no-var
  var __malleePool: Pool | undefined;
}

const pool =
  global.__malleePool ??
  new Pool({
    connectionString,
    max: 10,
  });

if (process.env.NODE_ENV !== "production") {
  global.__malleePool = pool;
}

export const db = drizzle(pool, { schema });
export { schema };
export type Db = typeof db;
