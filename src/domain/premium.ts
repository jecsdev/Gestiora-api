export const PACKAGE = "com.jecsdev.gestiora";
export const PRODUCT = "gestiora_premium";
export const OFFLINE_SECONDS = 72 * 3600;

const plans = {
  monthly: "renewing",
  "prepaid-1m": "prepaid",
  "prepaid-2m": "prepaid",
  "prepaid-3m": "prepaid",
  "prepaid-4m": "prepaid",
  "prepaid-6m": "prepaid",
  "prepaid-8m": "prepaid",
} as const;

export interface Subscription {
  state: string;
  acknowledged: boolean;
  test: boolean;
  start: number | null;
  owner?: string;
  linkedToken?: string;
  expiredToken?: string;
  expiredOwner?: string;
  items: { product: string; plan?: string; kind: string; expiry: number | null }[];
}

export type Decision =
  | { kind: "Verified"; expiry: number; plan: string; test: boolean; needsAck: boolean }
  | { kind: "Rejected"; code: string }
  | { kind: "Unavailable"; code: string };

export function decide(subscription: Subscription, now: number, allowTest: boolean): Decision {
  if (subscription.test && !allowTest) return { kind: "Rejected", code: "test_purchase" };

  switch (subscription.state) {
    case "ACTIVE":
    case "CANCELED":
    case "IN_GRACE_PERIOD":
      break;
    case "PENDING":
    case "PAUSED":
    case "ON_HOLD":
    case "EXPIRED":
    case "PENDING_PURCHASE_CANCELED":
      return { kind: "Rejected", code: "subscription_inactive" };
    default:
      return { kind: "Unavailable", code: "provider_response" };
  }

  if (subscription.start === null) return { kind: "Unavailable", code: "provider_response" };
  if (subscription.start > now) return { kind: "Rejected", code: "subscription_inactive" };

  const items = subscription.items.filter(({ product, plan, kind }) =>
    product === PRODUCT && plan !== undefined && Object.hasOwn(plans, plan) &&
    plans[plan as keyof typeof plans] === kind &&
    (subscription.state !== "IN_GRACE_PERIOD" || kind === "renewing"),
  );
  const effective = items.reduce<Subscription["items"][number] | undefined>((best, item) =>
    item.expiry !== null && item.expiry > (best?.expiry ?? now) ? item : best, undefined);
  if (!effective || !effective.plan || effective.expiry === null) {
    return { kind: "Rejected", code: items.length ? "subscription_inactive" : "product_or_plan" };
  }
  return {
    kind: "Verified",
    expiry: effective.expiry,
    plan: effective.plan,
    test: subscription.test,
    needsAck: !subscription.acknowledged,
  };
}
