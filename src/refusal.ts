// A refusal the person should see, shared by the hub and the modules it uses.

/** `code` is stable; `message` is for people; `extra` travels beside them in the reply (such as `retryAfter`). */
export class Refusal extends Error {
  readonly code: string;
  readonly extra: Record<string, unknown>;

  constructor(code: string, message: string, extra: Record<string, unknown> = {}) {
    super(message);
    this.code = code;
    this.extra = extra;
  }
}

export const refuse = (code: string, message: string, extra?: Record<string, unknown>): never => {
  throw new Refusal(code, message, extra);
};
