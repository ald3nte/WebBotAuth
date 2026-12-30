import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const migrationsDir = path.resolve(fileURLToPath(new URL("../../migrations/", import.meta.url)));

function normalizeParams(params) {
  return params.map((value) => {
    if (value === undefined) return null;
    if (typeof value === "boolean") return value ? 1 : 0;
    return value;
  });
}

export function migrationSql(name) {
  return fs.readFileSync(path.join(migrationsDir, name), "utf8");
}

export function applyMigrations(sqlite, names) {
  for (const name of names) {
    sqlite.exec(migrationSql(name));
  }
}

/**
 * Minimal D1-compatible wrapper around Node 22's built-in node:sqlite (DatabaseSync).
 * Supports prepare().bind().first()/all()/run() with D1-shaped meta.changes, plus a
 * failure injection hook (`db.failWhen = (sql, params) => Error | string | false`).
 */
export function createFakeD1(options = {}) {
  const migrations = options.migrations || ["0001_init.sql", "0002_lifecycle.sql"];
  const sqlite = new DatabaseSync(":memory:");
  applyMigrations(sqlite, migrations);
  const db = {
    sqlite,
    failWhen: options.failWhen || null,
    afterQuery: options.afterQuery || null,
    exec(sql) {
      sqlite.exec(sql);
    },
    rawAll(sql, ...params) {
      return sqlite.prepare(sql).all(...normalizeParams(params));
    },
    rawGet(sql, ...params) {
      return sqlite.prepare(sql).get(...normalizeParams(params)) ?? null;
    },
    rawRun(sql, ...params) {
      return sqlite.prepare(sql).run(...normalizeParams(params));
    },
    prepare(sql) {
      let bound = [];
      const checkFailure = () => {
        if (typeof db.failWhen === "function") {
          const failure = db.failWhen(sql, bound);
          if (failure) throw failure instanceof Error ? failure : new Error(String(failure));
        }
      };
      const statement = {
        bind(...params) {
          bound = normalizeParams(params);
          return statement;
        },
        async first(column) {
          checkFailure();
          const row = sqlite.prepare(sql).get(...bound) ?? null;
          if (typeof db.afterQuery === "function") await db.afterQuery(sql, bound, row);
          if (row && column !== undefined) return row[column];
          return row;
        },
        async all() {
          checkFailure();
          const results = sqlite.prepare(sql).all(...bound);
          if (typeof db.afterQuery === "function") await db.afterQuery(sql, bound, results);
          return { results, success: true, meta: { changes: 0, last_row_id: 0 } };
        },
        async run() {
          checkFailure();
          const result = sqlite.prepare(sql).run(...bound);
          const d1Result = {
            success: true,
            meta: {
              changes: Number(result.changes || 0),
              last_row_id: Number(result.lastInsertRowid || 0),
            },
          };
          if (typeof db.afterQuery === "function") await db.afterQuery(sql, bound, d1Result);
          return d1Result;
        },
      };
      return statement;
    },
    close() {
      sqlite.close();
    },
  };
  return db;
}
