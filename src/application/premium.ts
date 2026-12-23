import { ApiError, type PlayBilling } from "./ports";
import { decide, PRODUCT, type Decision } from "../domain/premium";

export interface Installation { id: string; x: string; y: string; play_owner: string }
export interface Purchase {
  id: string; sealed_token: string; installation_id: string; linked_id: string | null;
  plan: string | null; test: number; expires_at: number; active: number; checked_at: number;
}
interface Ack { purchase_id: string; deadline: number; attempts: number; lease?: string }
interface Notification { id: string; purchase_id: string; sealed_token: string; attempts: number; lease?: string }
export interface NoticeContext { type: string; order?: string; time?: string; refund?: number }
interface Review { code_hash: string; expires_at: number }

interface Store {
  installation(id: string): Promise<Installation | null>;
  installationByOwner(owner: string): Promise<Installation | null>;
  checkoutBinding?(anchor: string): Promise<string | null>;
  withPurchase<T>(id: string, now: number, operation: (lease: string) => Promise<T>): Promise<T>;
  purchase(id: string): Promise<Purchase | null>;
  purchaseIdentity?(current: string, previous: string): Promise<string>;
  alias?(digest: string, id: string): Promise<unknown>;
  successor(id: string): Promise<{ successor_id: string } | null>;
  currentPurchases(installation: string, now: number): Promise<{ results: Purchase[] }>;
  savePurchase(purchase: Purchase, lease: string, deadline: number | null, ownerLease?: string): Promise<void>;
  ack(id: string): Promise<Ack | null>;
  dueAcks(now: number, test?: boolean): Promise<{ results: Ack[] }>;
  claimAck?(id: string, now: number, lease: string): Promise<Ack | null>;
  retryAck(id: string, attempts: number, next: number, lease?: string, now?: number): Promise<unknown>;
  doneAck(id: string, lease?: string): Promise<unknown>;
  notification(id: string, purchase: string, token: string, now: number, context?: NoticeContext): Promise<unknown>;
  dueNotifications(now: number): Promise<{ results: Notification[] }>;
  doneNotification(id: string, lease?: string, unresolved?: string): Promise<unknown>;
  retryNotification(id: string, attempts: number, next: number, lease?: string): Promise<unknown>;
  activateReview(installation: string, hash: string, now: number): Promise<Review | null>;
  review(installation: string, now: number): Promise<Review | null>;
  entitlement(id: string, installation: string, purchase: string | null, review: string | null, expiry: number, now: number): Promise<void>;
  cleanup(now: number): Promise<unknown>;
  backlog?(now: number): Promise<{ ackAge: number | null; noticeAge: number | null }>;
}

export interface Grant {
  installation: string;
  thumbprint: string;
  source: "VerifiedPurchase" | "AuthorizedReview";
  expiry: number;
  test: boolean;
  scopes: string[];
}

interface Protection {
  hash(purpose: string, value: string): Promise<string>;
  hashes?(purpose: string, value: string): Promise<string[]>;
  needsEncryptionMigration?(value: string): boolean;
  encrypt(value: string, context: string): Promise<string>;
  decrypt(value: string, context: string): Promise<string>;
}

const scopes = ["advanced_records", "advanced_statistics", "journal", "pdf_export", "clinical_attachments"];
const verified = (entitlement: string, expiresAt: number) =>
  ({ v: 1, result: "Verified", entitlement, expiresAt } as const);
const rejected = (code: string) => ({ v: 1, result: "Rejected", code } as const);
const retryIn = (attempts: number) => Math.min(3600, 60 * 2 ** Math.min(attempts, 6));

const ackDelay = (attempts: number, remaining: number) => remaining <= 0
  ? Math.max(120, retryIn(attempts))
  : Math.min(retryIn(attempts), Math.max(15, Math.floor(remaining / 4)));

export class PremiumService {
  constructor(
    private readonly db: Store,
    private readonly play: PlayBilling,
    private readonly protect: Protection,
    private readonly signer: { issue(grant: Grant, now: number): Promise<{ id: string; expiry: number; token: string }> },
    private readonly billingMode: "disabled" | "license_test" | "commercial" | "sales_paused",
    private readonly now: () => number,
    private readonly access?: {
      holderForDevice(id: string): Promise<{ anchor: string; access_purchase: string | null } | null>;
      grantAccess(target: string, anchor: string, purchase: string, now: number): Promise<boolean>;
    },
  ) {}

  async verify(installation: Installation, product: string, token: string, autoRestore = false) {
    this.requireBilling();
    if (product !== PRODUCT) return rejected("product_or_plan");
    const device = await this.access?.holderForDevice(installation.id);
    const limited = this.access && (!device || device.access_purchase !== null);
    if (limited && !autoRestore) return rejected("purchase_binding");
    const owner = this.access ? device && await this.db.installation(device.anchor) : installation;
    if (device && !owner) return rejected("purchase_binding");
    const outcome = await this.reconcile(token, owner ?? undefined, !!this.access);
    if (outcome.decision.kind === "Rejected") return rejected(outcome.decision.code);
    if (outcome.decision.kind === "Unavailable" || !outcome.purchase) throw new ApiError(503, "provider_unavailable");
    if (limited && this.access && !await this.access.grantAccess(
      installation.id, outcome.purchase.installation_id, outcome.purchase.id, this.now(),
    )) return rejected("purchase_binding");
    return this.issue(installation, outcome.purchase, null);
  }

  async refresh(installation: Installation) {
    let unavailable = false;
    const device = await this.access?.holderForDevice(installation.id);
    const owner = this.billingMode === "disabled" ? null :
      this.access ? device && await this.db.installation(device.anchor) : installation;
    if (owner) {
      const results = device?.access_purchase
        ? [await this.db.purchase(device.access_purchase)]
        : (await this.db.currentPurchases(owner.id, this.now())).results;
      for (const purchase of results) {
        if (!purchase || purchase.installation_id !== owner.id) continue;
        try {
          const token = await this.protect.decrypt(purchase.sealed_token, purchase.id);
          const outcome = await this.reconcile(token, owner, !!this.access);
          if (outcome.decision.kind === "Unavailable") unavailable = true;
          if (outcome.decision.kind === "Verified" && outcome.purchase) return await this.issue(installation, outcome.purchase, null);
        } catch {
          unavailable = true;
        }
      }
    }
    const review = await this.db.review(installation.id, this.now());
    if (review) return this.issue(installation, null, review);
    if (unavailable) throw new ApiError(503, "provider_unavailable");
    return rejected("no_entitlement");
  }

  async activateReview(installation: Installation, code: string) {
    const hashes = await this.protect.hashes?.("review", code) ?? [await this.protect.hash("review", code)];
    for (const hash of hashes) {
      const review = await this.db.activateReview(installation.id, hash, this.now());
      if (review) return this.issue(installation, null, review);
    }
    return rejected("review_unavailable");
  }

  async queueNotification(id: string, token: string, context?: NoticeContext) {
    this.requireBilling();
    const purchase = await this.protect.hash(context?.type === "manual_refund_review" ? "refund" : "purchase", token);
    await this.db.notification(id, purchase, await this.protect.encrypt(token, purchase), this.now(), context);
  }

  requireCheckout() {
    this.requireBilling();
    if (this.billingMode === "sales_paused") throw new ApiError(503, "sales_paused");
  }

  requireBilling() {
    if (this.billingMode === "disabled") throw new ApiError(503, "billing_disabled");
  }

  async issue(installation: Installation, purchase: Purchase | null, review: Review | null) {
    const now = this.now();
    const signed = await this.signer.issue({
      installation: installation.id, thumbprint: installation.id, source: purchase ? "VerifiedPurchase" : "AuthorizedReview",
      expiry: purchase?.expires_at ?? Math.min(review!.expires_at, now + 24 * 3600),
      test: purchase?.test === 1, scopes,
    }, now);
    await this.db.entitlement(signed.id, installation.id, purchase?.id ?? null, review?.code_hash ?? null, signed.expiry, now);
    return verified(signed.token, signed.expiry);
  }

  async verifyRestore(anchor: string, product: string, token: string) {
    this.requireBilling();
    const owner = await this.db.installation(anchor);
    if (!owner || product !== PRODUCT) throw new ApiError(403, "recovery_denied");
    const outcome = await this.reconcile(token, owner, true);
    if (outcome.decision.kind === "Unavailable") throw new ApiError(503, "provider_unavailable");
    if (outcome.decision.kind !== "Verified" || !outcome.purchase) throw new ApiError(403, "recovery_denied");
    return outcome.purchase;
  }

  private async reconcile(token: string, requestOwner?: Installation, acknowledge = false) {
    const { id, current } = await this.purchaseIdentity(token);
    return this.db.withPurchase(id, this.now(), async lease => {
      const prior = await this.db.purchase(id);
      const denied = (code: string): { decision: Decision; purchase: null } =>
        ({ decision: { kind: "Rejected", code }, purchase: null });
      if (prior && requestOwner && prior.installation_id !== requestOwner.id) return denied("purchase_binding");

      const subscription = await this.play.get(token).catch(() => { throw new ApiError(503, "provider_unavailable"); });
      const now = this.now();
      if (await this.db.successor(id)) return denied("purchase_replaced");
      if (!subscription) {
        if (prior) await this.db.savePurchase({ ...prior, active: 0, checked_at: now }, lease, null);
        return denied("purchase_not_found");
      }

      const linkedId = subscription.linkedToken && subscription.linkedToken !== token
        ? (await this.purchaseIdentity(subscription.linkedToken)).id : null;
      const linked = linkedId ? await this.db.purchase(linkedId) : null;
      const allowedTest = this.billingMode === "license_test";
      if (subscription.test !== allowedTest) return denied(subscription.test ? "test_purchase" : "commercial_disabled");
      const expired = subscription.expiredToken ? await this.db.purchase((await this.purchaseIdentity(subscription.expiredToken)).id) : null;
      if ([prior, linked, expired].some(value => value && Boolean(value.test) !== subscription.test)) {
        return { decision: { kind: "Unavailable", code: "provider_response" } as Decision, purchase: null };
      }
      const historicalOwner = prior ?? linked ?? expired;
      const owner = historicalOwner
        ? await this.db.installation(historicalOwner.installation_id)
        : (subscription.owner ?? subscription.expiredOwner) ? await this.db.installationByOwner((subscription.owner ?? subscription.expiredOwner)!) : null;
      const conflictingLink = [prior, linked, expired].some(p => p && p.installation_id !== owner?.id);
      if (!owner || conflictingLink || (requestOwner && owner.id !== requestOwner.id) ||
        await this.conflictingBinding(subscription.owner, subscription.expiredOwner, owner)) return denied("purchase_binding");

      const commit = async (ownerLease?: string) => {
        if (await this.db.successor(id)) return denied("purchase_replaced");
        if (linkedId) {
          const current = await this.db.purchase(linkedId);
          if (current && current.installation_id !== owner.id) return denied("purchase_binding");
          const replacement = await this.db.successor(linkedId);
          if (replacement && replacement.successor_id !== id) {
            return { decision: { kind: "Unavailable", code: "provider_response" } as Decision, purchase: null };
          }
        }
        const decision = decide(subscription, now, allowedTest);
        if (decision.kind === "Unavailable") return { decision, purchase: null };
        if (decision.kind === "Rejected" && !prior) return { decision, purchase: null };
        const purchase: Purchase = {
          id, sealed_token: prior && !this.protect.needsEncryptionMigration?.(prior.sealed_token) ? prior.sealed_token : await this.protect.encrypt(token, id), installation_id: owner.id,
          linked_id: linkedId, plan: decision.kind === "Verified" ? decision.plan : prior?.plan ?? null,
          test: Number(subscription.test), expires_at: decision.kind === "Verified" ? decision.expiry : prior?.expires_at ?? now,
          active: Number(decision.kind === "Verified"), checked_at: now,
        };
        const deadline = decision.kind === "Verified" && decision.needsAck ? subscription.start! + (allowedTest ? 180 : 3 * 86400) : null;
        try {
          await this.db.savePurchase(purchase, lease, deadline, ownerLease);
        } catch (error) {
          if (error instanceof ApiError && error.code === "purchase_binding") return denied("purchase_binding");
          throw error;
        }
        if (current !== id) await this.db.alias?.(current, id);
        if (acknowledge && deadline !== null && this.access) {
          await this.acknowledgeDurably(id, token, lease);
        } else if (acknowledge && deadline !== null && await this.db.ack(id)) {
          await this.play.acknowledge(token);
          await this.db.doneAck(id);
        }
        return { decision, purchase };
      };
      return this.access ? this.db.withPurchase("owner:" + owner.id, this.now(), commit) : commit();
    });
  }

  private async purchaseIdentity(token: string) {
    const hashes = await this.protect.hashes?.("purchase", token) ?? [await this.protect.hash("purchase", token)];
    const [current, previous] = hashes;
    const id = await this.db.purchaseIdentity?.(current, previous ?? current) ?? current;
    return { current, id };
  }

  private async conflictingBinding(current: string | undefined, expired: string | undefined, owner: Installation) {
    const supplied = [current, expired].filter((value): value is string => !!value && value !== owner.play_owner);
    return supplied.length > 0 && !await this.acceptsBinding(supplied, owner.id);
  }

  private async acceptsBinding(bindings: string[], anchor: string) {
    const binding = await this.db.checkoutBinding?.(anchor);
    return bindings.every(value => value === binding);
  }

  private async acknowledgeDurably(id: string, token: string, lease: string) {
    const now = this.now();
    const job = await this.db.claimAck?.(id, now, lease);
    if (!job) return;
    if (job.deadline <= now + 3600) console.warn(JSON.stringify({ event: "ack_deadline_at_risk", secondsRemaining: job.deadline - now }));
    try {
      await this.play.acknowledge(token).catch(() => undefined);
      const current = await this.play.get(token);
      if (!current?.acknowledged) throw new Error("ack_unconfirmed");
      await this.db.doneAck(id, lease);
    } catch {
      const now = this.now();
      const delay = ackDelay(job.attempts, job.deadline - now);
      await this.db.retryAck(id, job.attempts, now + delay, lease);
      console.warn(JSON.stringify({ event: "ack_deferred" }));
    }
  }

  async scheduled() {
    const now = this.now();
    if (this.billingMode !== "disabled") {
      const { results: acks } = await this.db.dueAcks(now, this.billingMode === "license_test");
      for (const ack of acks) {
        try {
          const purchase = await this.db.purchase(ack.purchase_id);
          if (!purchase) throw new Error("ack_missing_purchase");
          if (ack.deadline <= now + 3600) console.warn(JSON.stringify({ event: "ack_deadline_at_risk" }));
          const token = await this.protect.decrypt(purchase.sealed_token, purchase.id);
          const { decision } = await this.reconcile(token, undefined, true);
          // Definitive removal is persisted by reconcile. A binding failure is retried for operator review.
          if (decision.kind === "Unavailable" || (decision.kind === "Rejected" && await this.db.ack(ack.purchase_id)) ||
              (!this.access && await this.db.ack(ack.purchase_id))) throw new Error("ack_deferred");
        } catch (error) {
          if (error instanceof ApiError && error.code === "purchase_busy") continue;
          const retry = ackDelay(ack.attempts, ack.deadline - now);
          await this.db.retryAck(ack.purchase_id, ack.attempts, now + retry, undefined, now);
          console.warn(JSON.stringify({ event: "ack_deferred" }));
        }
      }
      const { results: notices } = await this.db.dueNotifications(now);
      for (const notice of notices) {
        try {
          const token = await this.protect.decrypt(notice.sealed_token, notice.purchase_id);
          const { decision } = await this.reconcile(token, undefined, true);
          if (decision.kind === "Unavailable") throw new Error("rtdn_deferred");
          const unresolved = decision.kind === "Rejected" && decision.code === "purchase_binding" ? decision.code : undefined;
          await this.db.doneNotification(notice.id, notice.lease, unresolved);
          if (unresolved) console.warn(JSON.stringify({ event: "rtdn_unresolved" }));
        } catch {
          await this.db.retryNotification(notice.id, notice.attempts, now + retryIn(notice.attempts), notice.lease);
          console.warn(JSON.stringify({ event: "rtdn_deferred" }));
        }
      }
    }
    if (!this.access || Math.floor(now / 60) % 15 === 0) {
      if (this.billingMode !== "disabled" && this.db.backlog) {
        const backlog = await this.db.backlog(now);
        if (backlog.ackAge !== null || backlog.noticeAge !== null) {
          console.info(JSON.stringify({ event: "billing_backlog", ...backlog }));
        }
      }
      await this.db.cleanup(now);
    }
  }
}
