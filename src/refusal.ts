// A refusal the person should see, shared by the hub and the modules it uses.

/** `code` is stable; `message` is for people. */
export class Refusal extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export const refuse = (code: string, message: string): never => {
  throw new Refusal(code, message);
};
