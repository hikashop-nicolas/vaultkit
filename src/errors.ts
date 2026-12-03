export type VaultErrorCode = "not-kdbx" | "unsupported" | "wrong-key" | "damaged" | "too-costly" | "bad-key-file" | "save-check";
/** Messages never hold file contents or secrets. */
export class VaultError extends Error {
  constructor(readonly code: VaultErrorCode, message: string) {
    super(message);
    this.name = "VaultError";
  }
}
