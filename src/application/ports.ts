import type { Subscription } from "../domain/premium";

export interface PlayBilling {
  get(token: string): Promise<Subscription | null>;
  acknowledge(token: string): Promise<void>;
}

export class ApiError extends Error {
  constructor(readonly status: 400 | 401 | 403 | 409 | 413 | 415 | 429 | 503, readonly code: string) {
    super(code);
  }
}
