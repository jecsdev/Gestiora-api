import { ApiError } from "./ports";
import { PRODUCT } from "../domain/premium";
import type { Installation, PremiumService } from "./premium";

export interface Holder { id: string; anchor: string; binding: string }

type Evidence = { pairing: string } | { digest: string; next: string };

export interface RecoveryPersistence {
  holderForDevice(installation: string): Promise<(Holder & { access_purchase: string | null }) | null>;
  prepare(installation: string, id: string, binding: string, now: number): Promise<Holder>;
  pair(holder: Holder, authorizer: string, target: string, id: string, operation: string, now: number): Promise<{ id: string; expires_at: number }>;
  pairing(id: string, target: string, now: number): Promise<Holder | null>;
  code(digest: string): Promise<Holder | null>;
  replay(installation: string, operation: string, fingerprint: string): Promise<Holder | null>;
  codeIsCurrent(holder: Holder, digest: string): Promise<unknown>;
  changeCode(holder: Holder, installation: string, op: string, fingerprint: string, next: string | null, now: number): Promise<void>;
  attach(holder: Holder, target: string, op: string, fingerprint: string, authorization: Evidence,
    replace: string | null, purchase: string, now: number): Promise<void>;
  list(holder: Holder): Promise<{ results: { installationId: string; authorizedAt: number; manager: number }[] }>;
  revoke(holder: Holder, authorizer: string, target: string, now: number): Promise<void>;
}

export type PremiumRequest =
  | { action: "prepare" }
  | { action: "list" }
  | { action: "pair"; targetInstallation: string; operationId: string }
  | { action: "rotate_code" | "revoke_code"; operationId: string }
  | { action: "revoke_device"; targetInstallation: string }
  | { action: "restore"; operationId: string; purchaseToken: string; replaceInstallation?: string;
      authorization: { type: "pairing"; challenge: string } | { type: "code"; code: string } };

export class RecoveryService {
  constructor(private readonly store: RecoveryPersistence, private readonly premium: PremiumService,
    private readonly now: () => number, private readonly secret: {
      random(): string;
      digest(value: string): Promise<string>;
      recoveryCode(value: string): Promise<string>;
    }) {}

  async execute(device: Installation, request: PremiumRequest, fingerprint: string) {
    this.premium.requireBilling();
    const now = this.now();
    if (request.action === "prepare") {
      this.premium.requireCheckout();
      const holder = await this.store.prepare(device.id, this.secret.random(), this.secret.random(), now);
      return { v: 1, playAccountBinding: holder.binding };
    }
    if (request.action === "restore") return this.restore(device, request, fingerprint);
    const holder = await this.store.holderForDevice(device.id);
    if (!holder || holder.access_purchase !== null) throw new ApiError(403, "device_unauthorized");
    switch (request.action) {
      case "list":
        return { v: 1, devices: (await this.store.list(holder)).results.map(d => ({ ...d, manager: Boolean(d.manager) })) };
      case "pair": {
        const candidate = await this.secret.recoveryCode("pair:" + this.secret.random());
        const row = await this.store.pair(holder, device.id, request.targetInstallation, candidate, request.operationId, now);
        return { v: 1, challenge: row.id, expiresAt: row.expires_at };
      }
      case "revoke_device":
        await this.store.revoke(holder, device.id, request.targetInstallation, now);
        return { v: 1, status: "ok" };
      case "rotate_code":
      case "revoke_code": {
        const code = request.action === "rotate_code" ? await this.nextCode(device.id, request.operationId, fingerprint) : undefined;
        await this.store.changeCode(holder, device.id, request.operationId, fingerprint, code ? await this.secret.digest(code) : null, now);
        if (code && !await this.store.codeIsCurrent(holder, await this.secret.digest(code))) throw new ApiError(409, "code_rotated");
        return { v: 1, recoveryCode: code, status: "ok" };
      }
    }
  }

  private nextCode(device: string, operation: string, fingerprint: string) {
    return this.secret.recoveryCode(["code", device, operation, fingerprint].join(":"));
  }

  private async restore(device: Installation, request: Extract<PremiumRequest, { action: "restore" }>, fingerprint: string) {
    const { operationId, authorization, purchaseToken, replaceInstallation } = request;
    const now = this.now();
    if (replaceInstallation === device.id) throw new ApiError(409, "recovery_conflict");
    const replay = await this.store.replay(device.id, operationId, fingerprint);
    const codeDigest = authorization.type === "code" ? await this.secret.digest(authorization.code) : undefined;
    const holder = replay ?? (authorization.type === "pairing"
      ? await this.store.pairing(authorization.challenge, device.id, now)
      : await this.store.code(codeDigest!));
    if (!holder) throw new ApiError(403, "recovery_denied");
    const purchase = await this.premium.verifyRestore(holder.anchor, PRODUCT, purchaseToken);
    const next = codeDigest ? await this.nextCode(device.id, operationId, fingerprint) : undefined;
    const nextDigest = next ? await this.secret.digest(next) : undefined;
    if (!replay) {
      const evidence = authorization.type === "pairing" ? { pairing: authorization.challenge } : { digest: codeDigest!, next: nextDigest! };
      await this.store.attach(holder, device.id, operationId, fingerprint, evidence,
        replaceInstallation ?? null, purchase.id, this.now());
    }
    if (nextDigest && !await this.store.codeIsCurrent(holder, nextDigest)) throw new ApiError(409, "code_rotated");
    const grant = await this.premium.issue(device, purchase, null);
    return { ...grant, recoveryCode: next };
  }
}
