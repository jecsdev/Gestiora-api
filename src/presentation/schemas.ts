import { z } from "zod";

const coordinate = z.string().length(43).regex(/^[A-Za-z0-9_-]+$/);
const nonce = z.string().length(32).regex(/^[A-Za-z0-9_-]+$/);
const key = z.strictObject({ kty: z.literal("EC"), crv: z.literal("P-256"), x: coordinate, y: coordinate });
const version = z.literal(1);
export const auth = z.strictObject({
  installationId: coordinate, nonce, signature: z.string().length(86).regex(/^[A-Za-z0-9_-]+$/),
});
const challenge = z.strictObject({ v: version, action: z.literal("challenge"), installationId: coordinate });
const register = z.strictObject({ v: version, action: z.literal("register"), publicKey: key });
export const registration = z.discriminatedUnion("action", [challenge, register, register.extend({ action: z.literal("register_review") })]);
const token = z.string().min(1).max(2048).regex(/^[!-~]+$/);
export const verify = z.strictObject({
  v: version, productId: z.string().min(1).max(128), purchaseToken: token, autoRestore: z.boolean().optional(),
});
export const refresh = z.strictObject({ v: version });
export const review = z.strictObject({ v: version, code: z.string().min(24).max(128).regex(/^[A-Za-z0-9_-]+$/) });

export const push = z.object({
  subscription: z.string().min(1).max(512),
  message: z.object({ messageId: z.string().regex(/^\d{1,40}$/), data: z.string().min(1).max(12000) }),
});
export const notification = z.object({
  packageName: z.string().max(128),
  eventTimeMillis: z.union([z.string().regex(/^\d{1,16}$/), z.number().int().nonnegative()]).transform(String).optional(),
  subscriptionNotification: z.object({ purchaseToken: token, notificationType: z.number().int() }).optional(),
  voidedPurchaseNotification: z.object({ purchaseToken: token, productType: z.number().int(), orderId: z.string().max(128).optional(), refundType: z.number().int().optional() }).optional(),
  oneTimeProductNotification: z.object({}).optional(),
  pendingRefundReviewNotification: z.object({
    pendingRefundToken: token, orderId: z.string().max(128), refundReason: z.number().int(),
  }).optional(),
  testNotification: z.object({}).optional(),
}).refine(n => [
  n.subscriptionNotification, n.voidedPurchaseNotification, n.oneTimeProductNotification,
  n.pendingRefundReviewNotification, n.testNotification,
].filter(Boolean).length === 1);

const recoverySecret = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
export const premiumDevice = z.discriminatedUnion("action", [
  z.strictObject({ v: version, action: z.literal("prepare") }),
  z.strictObject({ v: version, action: z.literal("list") }),
  z.strictObject({ v: version, action: z.literal("pair"), targetInstallation: coordinate, operationId: nonce }),
  z.strictObject({ v: version, action: z.literal("revoke_device"), targetInstallation: coordinate }),
  z.strictObject({ v: version, action: z.literal(["rotate_code", "revoke_code"]), operationId: nonce }),
  z.strictObject({
    v: version, action: z.literal("restore"), operationId: nonce, purchaseToken: token,
    replaceInstallation: coordinate.optional(),
    authorization: z.discriminatedUnion("type", [
      z.strictObject({ type: z.literal("pairing"), challenge: recoverySecret }),
      z.strictObject({ type: z.literal("code"), code: recoverySecret }),
    ]),
  }),
]);