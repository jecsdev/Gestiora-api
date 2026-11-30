import { z } from "zod";
import type { PlayBilling } from "../../application/ports";
import { PACKAGE, PRODUCT, type Subscription } from "../../domain/premium";
import { GoogleOAuth, boundedFetch } from "../google-http";
export { boundedFetch } from "../google-http";

const timestamp = z.iso.datetime({ offset: true }).transform(value => Math.floor(Date.parse(value) / 1000));
export const playToken = z.string().min(1).max(2048).regex(/^[!-~]+$/);
const response = z.object({
  subscriptionState: z.enum(["UNSPECIFIED", "PENDING", "ACTIVE", "PAUSED", "IN_GRACE_PERIOD", "ON_HOLD", "CANCELED", "EXPIRED", "PENDING_PURCHASE_CANCELED"]
    .map(value => "SUBSCRIPTION_STATE_" + value)),
  startTime: timestamp.nullish(),
  acknowledgementState: z.enum(["ACKNOWLEDGEMENT_STATE_PENDING", "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED"]),
  testPurchase: z.object({}).nullish(),
  linkedPurchaseToken: playToken.nullish(),
  externalAccountIdentifiers: z.object({ obfuscatedExternalAccountId: z.string().max(64).nullish() }).nullish(),
  outOfAppPurchaseContext: z.object({
    expiredPurchaseToken: playToken.nullish(),
    expiredExternalAccountIdentifiers: z.object({ obfuscatedExternalAccountId: z.string().max(64).nullish() }).optional(),
  }).nullish(),
  lineItems: z.array(z.object({
    productId: z.string().min(1).max(128),
    expiryTime: timestamp.nullish(),
    offerDetails: z.object({ basePlanId: z.string().min(1).max(63) }).nullish(),
    autoRenewingPlan: z.object({ installmentDetails: z.unknown().optional() }).nullish(),
    prepaidPlan: z.object({}).nullish(),
  }).refine(item => !(item.autoRenewingPlan && item.prepaidPlan))).max(100).optional(),
});
const apiUrl = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/" + PACKAGE;

export function parseSubscription(input: unknown): Subscription {
  const data = response.parse(input);
  const items = (data.lineItems ?? []).map(item => ({
    product: item.productId, plan: item.offerDetails?.basePlanId, expiry: item.expiryTime ?? null,
    kind: item.prepaidPlan ? "prepaid" : item.autoRenewingPlan && !item.autoRenewingPlan.installmentDetails ? "renewing" : "unsupported",
  }));
  if (["SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_CANCELED", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD"].includes(data.subscriptionState) &&
    !items.some(item => item.expiry !== null && item.plan)) throw new Error("provider_response");

  return {
    state: data.subscriptionState.slice("SUBSCRIPTION_STATE_".length),
    acknowledged: data.acknowledgementState === "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED",
    start: data.startTime ?? null,
    test: data.testPurchase != null,
    linkedToken: data.linkedPurchaseToken ?? undefined,
    expiredToken: data.outOfAppPurchaseContext?.expiredPurchaseToken ?? undefined,
    expiredOwner: data.outOfAppPurchaseContext?.expiredExternalAccountIdentifiers?.obfuscatedExternalAccountId ?? undefined,
    owner: data.externalAccountIdentifiers?.obfuscatedExternalAccountId ?? undefined,
    items,
  };
}

export class GooglePlay implements PlayBilling {
  private readonly oauth: GoogleOAuth;
  constructor(secret: string, private readonly fetcher: typeof fetch = fetch, private readonly timeout = 2200) {
    this.oauth = new GoogleOAuth(secret, "https://www.googleapis.com/auth/androidpublisher", fetcher, timeout);
  }

  async get(token: string) {
    const res = await this.call("/purchases/subscriptionsv2/tokens/" + encodeURIComponent(token), "GET");
    if (res.ok) return parseSubscription(await res.json());
    await res.body?.cancel();
    if (res.status === 404 || res.status === 410) return null;
    throw new Error("provider_unavailable");
  }

  async acknowledge(token: string) {
    const res = await this.call("/purchases/subscriptions/" + PRODUCT + "/tokens/" + encodeURIComponent(token) + ":acknowledge", "POST");
    await res.body?.cancel();
    if (!res.ok) throw new Error("ack_deferred");
  }

  private async call(path: string, method: "GET" | "POST") {
    const res = await boundedFetch(this.fetcher, apiUrl + path, {
      method, headers: { authorization: "Bearer " + await this.oauth.authorize(), "content-type": "application/json" },
      body: method === "POST" ? "{}" : undefined,
    }, method === "GET", this.timeout);
    if (res.status === 401) this.oauth.invalidate();
    return res;
  }
}
