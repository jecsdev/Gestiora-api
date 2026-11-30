import type { SecretProtection } from "../security/crypto";

interface Row { rowid: number; id: string; sealed_token: string; purchase_id: string }

export class KeyMigration {
  constructor(private readonly db: D1Database, private readonly protection: SecretProtection,
    private readonly rotation: string) {}

  async step() {
    for (const table of ["purchases", "notifications"] as const) {
      const cursor = await this.db.prepare("SELECT last_row, done FROM key_migrations WHERE rotation = ? AND target = ?")
        .bind(this.rotation, table).first<{ last_row: number; done: number }>();
      if (cursor?.done) continue;
      const projection = table === "purchases" ? "id AS purchase_id" : "purchase_id";
      const { results } = await this.db.prepare(`SELECT rowid, id, sealed_token, ${projection}
        FROM ${table} WHERE rowid > ? AND sealed_token IS NOT NULL ORDER BY rowid LIMIT 2`)
        .bind(cursor?.last_row ?? 0).all<Row>();
      const statements: D1PreparedStatement[] = [];
      for (const row of results) {
        const token = await this.protection.decrypt(row.sealed_token, row.purchase_id);
        if (table === "purchases") {
          const alias = await this.protection.hash("purchase", token);
          statements.push(this.db.prepare(`INSERT INTO purchase_aliases SELECT ?, id FROM purchases
            WHERE id = ? ON CONFLICT(digest) DO NOTHING`).bind(alias, row.id));
        }
        if (this.protection.needsEncryptionMigration(row.sealed_token)) {
          const refreshed = await this.protection.encrypt(token, row.purchase_id);
          statements.push(this.db.prepare(`UPDATE ${table} SET sealed_token = ? WHERE id = ? AND sealed_token = ?`)
            .bind(refreshed, row.id, row.sealed_token));
        }
      }
      statements.push(this.db.prepare(`INSERT INTO key_migrations VALUES (?, ?, ?, ?)
        ON CONFLICT(rotation, target) DO UPDATE SET last_row = MAX(last_row, excluded.last_row),
        done = MAX(done, excluded.done)`).bind(this.rotation, table, results.at(-1)?.rowid ?? cursor?.last_row ?? 0, Number(results.length < 2)));
      await this.db.batch(statements);
      return;
    }
  }
}
