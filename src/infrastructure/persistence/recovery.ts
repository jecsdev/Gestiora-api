import { ApiError } from "../../application/ports";

import type { Holder, RecoveryPersistence } from "../../application/recovery";

export class RecoveryStore implements RecoveryPersistence {
  constructor(private readonly db: D1Database) {}

  private sql(sql: string, ...values: (string | number | null)[]) {
    return this.db.prepare(sql).bind(...values);
  }

  holderForDevice(installation: string) {
    return this.sql(`SELECT h.*, d.access_purchase FROM premium_holders h JOIN premium_devices d ON d.holder_id = h.id
      WHERE d.installation_id = ? AND d.revoked_at IS NULL`, installation).first<Holder & { access_purchase: string | null }>();
  }

  async grantAccess(target: string, anchor: string, purchase: string, now: number) {
    await this.sql(`INSERT INTO premium_devices (installation_id, holder_id, authorized_at, revoked_at, access_purchase, first_activation_at)
      SELECT ?, h.id, ?, NULL, p.id, NULL FROM premium_holders h JOIN purchases p ON p.installation_id = h.anchor
      WHERE h.anchor = ? AND p.id = ? AND p.active = 1 AND p.expires_at > ?
        AND NOT EXISTS (SELECT 1 FROM purchases WHERE installation_id = ? AND installation_id <> h.anchor)
      ON CONFLICT(installation_id) DO UPDATE SET access_purchase = excluded.access_purchase
        WHERE premium_devices.holder_id = excluded.holder_id AND premium_devices.revoked_at IS NULL
          AND premium_devices.access_purchase IS NOT NULL AND premium_devices.access_purchase <> excluded.access_purchase`,
      target, now, anchor, purchase, now, target).run();
    const current = await this.holderForDevice(target);
    return current?.anchor === anchor && (current.access_purchase === null || current.access_purchase === purchase);
  }

  async prepare(installation: string, id: string, binding: string, now: number) {
    await this.db.batch([
      this.sql(`INSERT INTO premium_holders SELECT ?, id, CASE WHEN EXISTS (SELECT 1 FROM purchases WHERE installation_id = installations.id) THEN play_owner ELSE ? END, ? FROM installations
        WHERE id = ? AND NOT EXISTS (SELECT 1 FROM premium_devices WHERE installation_id = ?)
        ON CONFLICT(anchor) DO NOTHING`, id, binding, now, installation, installation),
      this.sql(`INSERT INTO provisional_holders (anchor) SELECT anchor FROM premium_holders
        WHERE id = ? AND anchor = ? AND NOT EXISTS (SELECT 1 FROM purchases WHERE installation_id = ?)`,
      id, installation, installation),
      this.sql(`INSERT INTO premium_devices (installation_id, holder_id, authorized_at, revoked_at, first_activation_at) SELECT anchor, id, ?, NULL, NULL FROM premium_holders WHERE anchor = ?
        ON CONFLICT(installation_id) DO NOTHING`, now, installation),
    ]);
    const holder = await this.holderForDevice(installation);
    if (!holder || holder.access_purchase !== null) throw new ApiError(403, "device_unauthorized");
    return holder;
  }

  async pair(holder: Holder, authorizer: string, target: string, id: string, operation: string, now: number) {
    const row = await this.sql(`INSERT INTO pairing_challenges
      SELECT ?, ?, ?, ?, ?, ?, NULL WHERE ? <> ? AND EXISTS (SELECT 1 FROM installations WHERE id = ?)
      AND EXISTS (SELECT 1 FROM premium_devices WHERE installation_id = ? AND holder_id = ? AND revoked_at IS NULL AND access_purchase IS NULL)
      ON CONFLICT(authorizer, operation_id) DO UPDATE SET expires_at = pairing_challenges.expires_at
      WHERE holder_id = excluded.holder_id AND authorizer = excluded.authorizer AND target = excluded.target
      RETURNING id, expires_at, consumed_at`, id, holder.id, authorizer, target, now + 300, operation, authorizer, target, target, authorizer, holder.id)
      .first<{ id: string; expires_at: number; consumed_at: number | null }>();
    if (!row || row.expires_at <= now || row.consumed_at !== null) throw new ApiError(409, "pairing_unavailable");
    return row;
  }

  pairing(id: string, target: string, now: number) {
    return this.sql(`SELECT h.* FROM pairing_challenges p JOIN premium_holders h ON p.holder_id = h.id
      JOIN premium_devices d ON d.installation_id = p.authorizer AND d.holder_id = h.id
      WHERE p.id = ? AND p.target = ? AND p.expires_at > ? AND p.consumed_at IS NULL AND d.revoked_at IS NULL AND d.access_purchase IS NULL`, id, target, now).first<Holder>();
  }

  code(digest: string) {
    return this.sql(`SELECT h.* FROM recovery_codes r JOIN premium_holders h ON h.id = r.holder_id
      WHERE r.digest = ?`, digest).first<Holder>();
  }

  replay(installation: string, operation: string, fingerprint: string) {
    return this.sql(`SELECT h.* FROM premium_operations o JOIN premium_holders h ON h.id = o.holder_id
      JOIN premium_devices d ON d.installation_id = o.installation_id AND d.holder_id = h.id
      WHERE o.installation_id = ? AND o.operation_id = ? AND o.fingerprint = ? AND d.revoked_at IS NULL AND d.access_purchase IS NULL`,
    installation, operation, fingerprint).first<Holder>();
  }

  codeIsCurrent(holder: Holder, digest: string) {
    return this.sql("SELECT 1 FROM recovery_codes WHERE holder_id = ? AND digest = ?", holder.id, digest).first();
  }

  async changeCode(holder: Holder, installation: string, op: string, fingerprint: string, next: string | null, now: number) {
    const receipt = crypto.randomUUID();
    const gate = this.gate();
    const result = await this.db.batch([
      this.sql(`INSERT INTO premium_operations SELECT ?, ?, ?, ?, ?
        WHERE EXISTS (SELECT 1 FROM premium_devices WHERE installation_id = ? AND holder_id = ? AND revoked_at IS NULL AND access_purchase IS NULL)
        ON CONFLICT DO NOTHING`, installation, op, receipt, holder.id, now, installation, holder.id),
      next ? this.sql(`INSERT INTO recovery_codes SELECT ?, ? WHERE ${gate}
        ON CONFLICT(holder_id) DO UPDATE SET digest = excluded.digest`, holder.id, next, installation, op, receipt)
        : this.sql(`DELETE FROM recovery_codes WHERE holder_id = ? AND ${gate}`, holder.id, installation, op, receipt),
      this.seal(installation, op, receipt, fingerprint),
    ]);
    if (!result[0].meta.changes && !await this.replay(installation, op, fingerprint)) throw new ApiError(409, "operation_conflict");
  }

  async attach(holder: Holder, target: string, op: string, fingerprint: string,
    authorization: { pairing: string } | { digest: string; next: string }, replace: string | null, purchase: string, now: number) {
    const receipt = crypto.randomUUID();
    const gate = this.gate();
    const evidence = "pairing" in authorization
      ? `EXISTS (SELECT 1 FROM pairing_challenges p JOIN premium_devices d ON d.installation_id = p.authorizer
        AND d.holder_id = p.holder_id AND d.revoked_at IS NULL AND d.access_purchase IS NULL
        WHERE p.id = ? AND p.target = ? AND p.holder_id = ? AND p.expires_at > ? AND p.consumed_at IS NULL)`
      : "EXISTS (SELECT 1 FROM recovery_codes WHERE digest = ? AND holder_id = ?)";
    const inputs = "pairing" in authorization ? [authorization.pairing, target, holder.id, now] : [authorization.digest, holder.id];
    const result = await this.db.batch([
      this.sql(`INSERT INTO premium_operations SELECT ?, ?, ?, ?, ? WHERE ${evidence}
        AND NOT EXISTS (SELECT 1 FROM premium_devices d WHERE d.installation_id = ? AND d.holder_id <> ?
          AND NOT (d.revoked_at IS NULL AND EXISTS (
            SELECT 1 FROM provisional_holders p JOIN premium_holders h USING (anchor)
            WHERE p.anchor = d.installation_id AND p.detached = 0 AND h.id = d.holder_id
              AND NOT EXISTS (SELECT 1 FROM premium_devices other WHERE other.holder_id = h.id AND other.installation_id <> h.anchor)
              AND NOT EXISTS (SELECT 1 FROM recovery_codes WHERE holder_id = h.id)
          )))
        AND NOT EXISTS (SELECT 1 FROM purchases WHERE installation_id = ? AND installation_id <> ?)
        AND EXISTS (SELECT 1 FROM purchases WHERE id = ? AND installation_id = ? AND active = 1 AND expires_at > ?)
        AND (? IS NULL OR EXISTS (SELECT 1 FROM premium_devices WHERE installation_id = ? AND holder_id = ? AND revoked_at IS NULL))
        ON CONFLICT DO NOTHING`, target, op, receipt, holder.id, now, ...inputs,
        target, holder.id, target, holder.anchor, purchase, holder.anchor, now, replace, replace, holder.id),
      this.sql(`UPDATE provisional_holders SET detached = 1 WHERE anchor = ? AND detached = 0
        AND EXISTS (SELECT 1 FROM premium_devices WHERE installation_id = ? AND holder_id <> ?) AND ${gate}`,
      target, target, holder.id, target, op, receipt),
      this.sql(`UPDATE premium_devices SET revoked_at = ? WHERE installation_id = ? AND ${gate}`, now, replace, target, op, receipt),
      this.sql(`INSERT INTO premium_devices (installation_id, holder_id, authorized_at, revoked_at, first_activation_at) SELECT ?, ?, ?, NULL, NULL WHERE ${gate}
        ON CONFLICT(installation_id) DO UPDATE SET
          first_activation_at = CASE WHEN premium_devices.holder_id = excluded.holder_id THEN premium_devices.first_activation_at ELSE NULL END,
          holder_id = excluded.holder_id, revoked_at = NULL, authorized_at = excluded.authorized_at, access_purchase = NULL`,
      target, holder.id, now, target, op, receipt),
      "pairing" in authorization ? this.sql(`UPDATE pairing_challenges SET consumed_at = ? WHERE id = ? AND ${gate}`,
        now, authorization.pairing, target, op, receipt)
        : this.sql(`UPDATE recovery_codes SET digest = ? WHERE holder_id = ? AND ${gate}`,
          authorization.next, holder.id, target, op, receipt),
      this.seal(target, op, receipt, fingerprint),
    ]);
    if (!result[0].meta.changes && !await this.replay(target, op, fingerprint)) throw new ApiError(409, "recovery_conflict");
  }

  list(holder: Holder) {
    return this.sql(`SELECT installation_id AS installationId, authorized_at AS authorizedAt, access_purchase IS NULL AS manager
      FROM premium_devices WHERE holder_id = ? AND revoked_at IS NULL ORDER BY authorized_at, installation_id`, holder.id)
      .all<{ installationId: string; authorizedAt: number; manager: number }>();
  }

  async revoke(holder: Holder, authorizer: string, target: string, now: number) {
    const result = await this.sql(`UPDATE premium_devices SET revoked_at = ? WHERE holder_id = ? AND installation_id = ? AND revoked_at IS NULL
      AND EXISTS (SELECT 1 FROM premium_devices WHERE holder_id = ? AND installation_id <> ? AND revoked_at IS NULL AND access_purchase IS NULL)
      AND EXISTS (SELECT 1 FROM premium_devices WHERE holder_id = ? AND installation_id = ? AND revoked_at IS NULL AND access_purchase IS NULL)`,
    now, holder.id, target, holder.id, target, holder.id, authorizer).run();
    if (!result.meta.changes) throw new ApiError(409, "recovery_conflict");
  }

  private gate() {
    return "EXISTS (SELECT 1 FROM premium_operations WHERE installation_id = ? AND operation_id = ? AND fingerprint = ?)";
  }

  private seal(installation: string, op: string, receipt: string, fingerprint: string) {
    return this.sql(`UPDATE premium_operations SET fingerprint = ? WHERE installation_id = ? AND operation_id = ? AND fingerprint = ?`,
      fingerprint, installation, op, receipt);
  }
}
