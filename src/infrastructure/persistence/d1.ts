import { ApiError } from "../../application/ports";
import { randomId } from "../security/crypto";

export interface Installation { id: string; x: string; y: string; play_owner: string }
export interface Purchase {
  id: string; sealed_token: string; installation_id: string; linked_id: string | null;
  plan: string | null; test: number; expires_at: number; active: number; checked_at: number;
}
export interface Ack { purchase_id: string; deadline: number; next_at: number; attempts: number; lease?: string }
export interface Notification { id: string; purchase_id: string; sealed_token: string; attempts: number; lease?: string }
import type { NoticeContext } from "../../application/premium";
export interface Review { code_hash: string; expires_at: number }

export class D1Store {
  constructor(private readonly db: D1Database, private readonly phase2 = false) {}

  private sql(query: string, ...params: (string | number | null)[]) {
    return this.db.prepare(query).bind(...params);
  }

  async limit(key: string, window: number, max: number) {
    const hit = await this.sql(
      `INSERT INTO rate_buckets VALUES (?, ?, 1) ON CONFLICT (key, window)
       DO UPDATE SET hits = hits + 1 WHERE hits < ? RETURNING hits`, key, window, max,
    ).first();
    if (!hit) throw new ApiError(429, "rate_limited");
  }

  challenge(id: string, installation: string, expiry: number) {
    return this.sql("INSERT INTO challenges VALUES (?, ?, ?)", id, installation, expiry).run();
  }

  consumeChallenge(id: string, installation: string, now: number) {
    return this.sql("DELETE FROM challenges WHERE id = ? AND installation_id = ? AND expires_at > ? RETURNING id",
      id, installation, now).first();
  }

  installation(id: string) {
    return this.sql("SELECT id, x, y, play_owner FROM installations WHERE id = ?", id).first<Installation>();
  }

  installationByOwner(owner: string) {
    if (!this.phase2) return this.sql("SELECT id, x, y, play_owner FROM installations WHERE play_owner = ?", owner).first<Installation>();
    return this.sql(`SELECT i.id, i.x, i.y, i.play_owner FROM installations i
      WHERE i.play_owner = ? OR i.id = (SELECT anchor FROM premium_holders WHERE binding = ?)`, owner, owner).first<Installation>();
  }

  async checkoutBinding(anchor: string) {
    if (!this.phase2) return null;
    return (await this.sql("SELECT binding FROM premium_holders WHERE anchor = ?", anchor).first<{ binding: string }>())?.binding ?? null;
  }

  register(installation: Installation, now: number) {
    return this.sql(`INSERT INTO installations VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT (id) DO UPDATE SET seen_at = excluded.seen_at
      RETURNING id, x, y, play_owner`, installation.id, installation.x, installation.y, installation.play_owner, now, now).first<Installation>();
  }

  async withPurchase<T>(id: string, now: number, operation: (lease: string) => Promise<T>): Promise<T> {
    const lease = randomId();
    const lock = await this.sql(`INSERT INTO purchase_locks VALUES (?, ?, ?)
      ON CONFLICT (id) DO UPDATE SET lease = excluded.lease, expires_at = excluded.expires_at
      WHERE expires_at <= ? RETURNING lease`, id, lease, now + 30, now).first();
    if (!lock) throw new ApiError(503, "purchase_busy");
    try {
      return await operation(lease);
    } finally {
      await this.sql("DELETE FROM purchase_locks WHERE id = ? AND lease = ?", id, lease).run();
    }
  }

  purchase(id: string) {
    return this.sql("SELECT * FROM purchases WHERE id = ?", id).first<Purchase>();
  }

  async purchaseIdentity(current: string, previous: string) {
    if (!this.phase2) return current;
    const known = await this.sql(`SELECT purchase_id AS id FROM purchase_aliases WHERE digest IN (?, ?)
      UNION ALL SELECT id FROM purchases WHERE id = ? OR id = ?
      UNION ALL SELECT id FROM purchase_successors WHERE id = ? OR id = ? LIMIT 1`,
    current, previous, current, previous, current, previous).first<{ id: string }>();
    return known?.id ?? current;
  }

  alias(digest: string, id: string) {
    return this.sql("INSERT INTO purchase_aliases VALUES (?, ?) ON CONFLICT(digest) DO NOTHING", digest, id).run();
  }

  successor(id: string) {
    return this.sql("SELECT successor_id FROM purchase_successors WHERE id = ?", id).first<{ successor_id: string }>();
  }

  currentPurchases(installation: string, now: number) {
    return this.sql(`SELECT * FROM purchases WHERE installation_id = ? AND
      (active = 1 OR checked_at > ?) ORDER BY active DESC, expires_at DESC LIMIT ?`, installation, now - 86400 * 7, this.phase2 ? 2 : 3).all<Purchase>();
  }

  async savePurchase(p: Purchase, lease: string, deadline: number | null, ownerLease?: string) {
    // The restore batch can detach an unpurchased checkout while Google is responding.
    const attached = this.phase2 ? "AND NOT EXISTS (SELECT 1 FROM provisional_holders WHERE anchor = ? AND detached = 1)" : "";
    const guard = this.sql(`INSERT INTO purchases
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM purchase_locks WHERE id = ? AND lease = ?)
      AND (? IS NULL OR EXISTS (SELECT 1 FROM purchase_locks WHERE id = ? AND lease = ?))
      AND NOT EXISTS (SELECT 1 FROM purchase_successors WHERE id = ?)
      ${attached}
      ON CONFLICT (id) DO UPDATE SET linked_id = excluded.linked_id, plan = excluded.plan,
      expires_at = excluded.expires_at, active = excluded.active, checked_at = excluded.checked_at, sealed_token = excluded.sealed_token
      WHERE purchases.installation_id = excluded.installation_id AND purchases.test = excluded.test`,
      p.id, p.sealed_token, p.installation_id, p.linked_id, p.plan, p.test, p.expires_at, p.active, p.checked_at, p.id, lease, ownerLease ?? null, "owner:" + p.installation_id, ownerLease ?? null, p.id, ...(this.phase2 ? [p.installation_id] : []));
    const guarded = `EXISTS (SELECT 1 FROM purchase_locks WHERE id = ? AND lease = ?)
      AND (? IS NULL OR EXISTS (SELECT 1 FROM purchase_locks WHERE id = ? AND lease = ?))
      AND NOT EXISTS (SELECT 1 FROM purchase_successors WHERE id = ?)
      AND EXISTS (SELECT 1 FROM purchases WHERE id = ? AND installation_id = ? AND test = ?)`;
    const fence = [p.id, lease, ownerLease ?? null, "owner:" + p.installation_id, ownerLease ?? null,
      p.id, p.id, p.installation_id, p.test];
    const jobs = [guard];
    if (this.phase2) jobs.push(this.sql(`DELETE FROM provisional_holders WHERE anchor = ? AND detached = 0 AND ${guarded}`,
      p.installation_id, ...fence));
    if (deadline !== null) {
      jobs.push(this.sql(`INSERT INTO acknowledgments (purchase_id, deadline, next_at)
        SELECT ?, ?, ? WHERE ${guarded} AND EXISTS (SELECT 1 FROM purchases WHERE id = ? AND active = 1)
        ON CONFLICT (purchase_id) DO NOTHING`, p.id, deadline, p.checked_at, ...fence, p.id));
    } else {
      jobs.push(this.sql(`DELETE FROM acknowledgments WHERE purchase_id = ? AND ${guarded}`, p.id, ...fence));
    }
    if (!p.active) {
      jobs.push(this.sql(`UPDATE entitlements SET revoked_at = ? WHERE purchase_id = ? AND revoked_at IS NULL AND ${guarded}`,
        p.checked_at, p.id, ...fence));
    }
    if (p.active && p.linked_id) {
      const effective = `${guarded} AND EXISTS (SELECT 1 FROM purchases WHERE id = ? AND active = 1)`;
      jobs.push(
        this.sql(`INSERT INTO purchase_successors SELECT ?, ?, ? WHERE ${effective}
          ON CONFLICT (id) DO NOTHING`, p.linked_id, p.id, p.checked_at, ...fence, p.id),
        this.sql(`UPDATE purchases SET active = 0, checked_at = ?
          WHERE id = ? AND installation_id = ? AND ${effective}`, p.checked_at, p.linked_id, p.installation_id, ...fence, p.id),
        this.sql(`UPDATE entitlements SET revoked_at = ? WHERE purchase_id = ? AND installation_id = ?
          AND revoked_at IS NULL AND ${effective}`, p.checked_at, p.linked_id, p.installation_id, ...fence, p.id),
        this.sql(`DELETE FROM acknowledgments WHERE purchase_id = ? AND ${effective}`, p.linked_id, ...fence, p.id),
      );
    }
    const results = await this.db.batch(jobs);
    if (results[0].meta.changes !== 1) {
      if (this.phase2 && await this.sql("SELECT 1 FROM provisional_holders WHERE anchor = ? AND detached = 1", p.installation_id).first()) {
        console.warn(JSON.stringify({ event: "detached_checkout_review" }));
        throw new ApiError(409, "purchase_binding");
      }
      throw new ApiError(503, "purchase_busy");
    }
  }

  ack(id: string) {
    return this.sql("SELECT * FROM acknowledgments WHERE purchase_id = ?", id).first<Ack>();
  }

  claimAck(id: string, now: number, lease: string) {
    return this.sql(`UPDATE acknowledgments SET lease = ?, lease_until = ? WHERE purchase_id = ? AND next_at <= ?
      AND lease_until <= ? RETURNING *`, lease, now + 45, id, now, now).first<Ack>();
  }

  dueAcks(now: number, test = false) {
    if (this.phase2) return this.sql(`SELECT a.* FROM acknowledgments a JOIN purchases p ON p.id = a.purchase_id
      WHERE a.next_at <= ? AND a.lease_until <= ? AND p.test = ? ORDER BY a.next_at, a.deadline, a.purchase_id LIMIT 1`,
    now, now, Number(test)).all<Ack>();
    return this.sql("SELECT * FROM acknowledgments WHERE next_at <= ? ORDER BY next_at, rowid LIMIT 2", now).all<Ack>();
  }

  retryAck(id: string, attempts: number, next: number, lease?: string, now = Math.floor(Date.now() / 1000)) {
    if (this.phase2) return this.sql(`UPDATE acknowledgments SET attempts = attempts + 1, next_at = ?, lease = NULL, lease_until = 0
      WHERE purchase_id = ? AND attempts = ? AND (lease = ? OR (? IS NULL AND lease_until <= ?))`, next, id, attempts,
      lease ?? null, lease ?? null, now).run();
    return this.sql("UPDATE acknowledgments SET attempts = attempts + 1, next_at = ? WHERE purchase_id = ? AND attempts = ?",
      next, id, attempts).run();
  }

  doneAck(id: string, lease?: string) {
    if (lease) return this.sql("DELETE FROM acknowledgments WHERE purchase_id = ? AND lease = ?", id, lease).run();
    return this.sql("DELETE FROM acknowledgments WHERE purchase_id = ?", id).run();
  }

  notification(id: string, purchase: string, token: string, now: number, context?: NoticeContext) {
    if (this.phase2) return this.sql(`INSERT INTO notifications (id, purchase_id, sealed_token, received_at, next_at, event_type, order_id, event_time, refund_type, resolution)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
    id, purchase, token, now, now, context?.type ?? null, context?.order ?? null, context?.time ?? null, context?.refund ?? null,
      context?.type === "manual_refund_review" ? context.type : null).run();
    return this.sql(`INSERT INTO notifications (id, purchase_id, sealed_token, received_at, next_at)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`, id, purchase, token, now, now).run();
  }

  dueNotifications(now: number) {
    if (this.phase2) return this.sql(`UPDATE notifications SET lease = ?, lease_until = ? WHERE id IN
      (SELECT id FROM notifications WHERE done = 0 AND (resolution IS NULL OR resolution <> 'manual_refund_review') AND next_at <= ? AND lease_until <= ? ORDER BY next_at, rowid LIMIT 1)
      RETURNING id, purchase_id, sealed_token, attempts, lease`, randomId(), now + 90, now, now).all<Notification>();
    return this.sql("SELECT * FROM notifications WHERE done = 0 AND next_at <= ? ORDER BY next_at, rowid LIMIT 2", now).all<Notification>();
  }

  doneNotification(id: string, lease?: string, unresolved?: string) {
    if (lease && unresolved) return this.sql(`UPDATE notifications SET resolution = ?, lease = NULL, lease_until = 0,
      next_at = lease_until + 21600, attempts = attempts + 1 WHERE id = ? AND lease = ?`, unresolved, id, lease).run();
    if (lease) return this.sql(`UPDATE notifications SET done = 1, sealed_token = NULL, resolution = 'resolved',
      lease = NULL, lease_until = 0 WHERE id = ? AND lease = ?`, id, lease).run();
    return this.sql("UPDATE notifications SET done = 1, sealed_token = NULL WHERE id = ?", id).run();
  }

  retryNotification(id: string, attempts: number, next: number, lease?: string) {
    if (lease) return this.sql(`UPDATE notifications SET attempts = attempts + 1, next_at = ?, lease = NULL, lease_until = 0
      WHERE id = ? AND done = 0 AND lease = ?`, next, id, lease).run();
    return this.sql("UPDATE notifications SET attempts = attempts + 1, next_at = ? WHERE id = ? AND done = 0 AND attempts = ?",
      next, id, attempts).run();
  }

  async activateReview(installation: string, hash: string, now: number) {
    return this.sql(`INSERT INTO reviews
      SELECT ?, code_hash, expires_at FROM review_codes WHERE code_hash = ? AND revoked_at IS NULL AND expires_at > ?
      ON CONFLICT (installation_id) DO UPDATE SET code_hash = excluded.code_hash, expires_at = excluded.expires_at
      RETURNING code_hash, expires_at`, installation, hash, now).first<Review>();
  }

  review(installation: string, now: number) {
    return this.sql(`SELECT r.code_hash, MIN(r.expires_at, c.expires_at) AS expires_at FROM reviews r
      JOIN review_codes c USING (code_hash) WHERE installation_id = ? AND c.revoked_at IS NULL
      AND r.expires_at > ? AND c.expires_at > ?`, installation, now, now).first<Review>();
  }

  async entitlement(id: string, installation: string, purchase: string | null, review: string | null, expiry: number, now: number) {
    const owner = this.phase2 ? `installation_id IN (SELECT h.anchor FROM premium_holders h JOIN premium_devices d
      ON d.holder_id = h.id WHERE d.installation_id = ? AND d.revoked_at IS NULL
        AND (d.access_purchase IS NULL OR d.access_purchase = purchases.id))` : "installation_id = ?";
    const result = await this.sql(`INSERT INTO entitlements (id, installation_id, purchase_id, review_code, expires_at)
      SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM purchases WHERE id = ? AND ${owner} AND active = 1 AND expires_at >= ?)
      OR EXISTS (SELECT 1 FROM reviews r JOIN review_codes c USING (code_hash)
        WHERE r.installation_id = ? AND r.code_hash = ? AND c.revoked_at IS NULL AND r.expires_at > ? AND c.expires_at >= ?)`,
      id, installation, purchase, review, expiry, purchase, installation, expiry, installation, review, now, expiry).run();
    if (result.meta.changes !== 1) throw new ApiError(503, "entitlement_changed");
    if (this.phase2 && purchase) await this.observeActivation(installation, now);
  }

  // Independent of authorization. Count each key once, even across concurrent retries.
  private async observeActivation(installation: string, now: number) {
    try {
      const [marked, recent] = await this.db.batch<{ first_activation_at: number }>([
        this.sql(`UPDATE premium_devices SET first_activation_at = ?
          WHERE installation_id = ? AND first_activation_at IS NULL AND revoked_at IS NULL`, now, installation),
        this.sql(`SELECT first_activation_at FROM premium_devices
          WHERE holder_id = (SELECT holder_id FROM premium_devices WHERE installation_id = ?)
          AND first_activation_at > ? ORDER BY first_activation_at DESC LIMIT 21`, installation, now - 86400),
      ]);
      if (!marked.meta.changes) return;
      // One extra row distinguishes crossing the threshold from staying above it.
      for (const [threshold, windowSeconds] of [[5, 86400], [20, 3600]] as const) {
        if (recent.results.filter(row => row.first_activation_at > now - windowSeconds).length === threshold) {
          console.warn(JSON.stringify({ event: "premium_activation_spike", mode: "observe", threshold, windowSeconds }));
        }
      }
    } catch {
      console.warn(JSON.stringify({ event: "premium_activation_observation_failed" }));
    }
  }

  async backlog(now: number) {
    const { results } = await this.sql(`SELECT
      (SELECT MAX(0, ? - next_at) FROM acknowledgments ORDER BY next_at LIMIT 1) AS ackAge,
      (SELECT MAX(0, ? - received_at) FROM notifications WHERE done = 0 ORDER BY received_at LIMIT 1) AS noticeAge`, now, now)
      .all<{ ackAge: number | null; noticeAge: number | null }>();
    return results[0];
  }

  cleanup(now: number) {
    const queries = [
      this.sql("DELETE FROM challenges WHERE id IN (SELECT id FROM challenges WHERE expires_at <= ? LIMIT 200)", now),
      this.sql("DELETE FROM rate_buckets WHERE window < ? AND rowid IN (SELECT rowid FROM rate_buckets WHERE window < ? LIMIT 200)", now - 7200, now - 7200),
      this.sql("DELETE FROM purchase_locks WHERE id IN (SELECT id FROM purchase_locks WHERE expires_at <= ? LIMIT 200)", now),
      this.sql(`DELETE FROM purchase_successors WHERE id IN (SELECT id FROM purchase_successors WHERE replaced_at < ?
        AND id NOT IN (SELECT id FROM purchases) LIMIT 100)`, now - 90 * 86400),
      this.sql("DELETE FROM entitlements WHERE id IN (SELECT id FROM entitlements WHERE expires_at < ? LIMIT 100)", now - 7 * 86400),
      this.sql("DELETE FROM notifications WHERE id IN (SELECT id FROM notifications WHERE done = 1 AND received_at < ? LIMIT 100)", now - 30 * 86400),
      this.sql(`DELETE FROM purchases WHERE id IN (SELECT id FROM purchases WHERE checked_at < ?
        AND expires_at < ? AND id NOT IN (SELECT purchase_id FROM acknowledgments) LIMIT 100)`, now - 90 * 86400, now),
    ];
    if (this.phase2) queries.push(
      this.sql(`DELETE FROM purchase_aliases WHERE digest IN (SELECT digest FROM purchase_aliases a
        WHERE NOT EXISTS (SELECT 1 FROM purchases WHERE id = a.purchase_id)
        AND NOT EXISTS (SELECT 1 FROM purchase_successors WHERE id = a.purchase_id) LIMIT 100)`),
      this.sql("DELETE FROM pairing_challenges WHERE id IN (SELECT id FROM pairing_challenges WHERE expires_at < ? LIMIT 100)", now - 86400),
      this.sql(`DELETE FROM premium_operations WHERE rowid IN
        (SELECT rowid FROM premium_operations WHERE created_at < ? LIMIT 100)`, now - 7 * 86400),
    );
    return this.db.batch(queries);
  }
}
