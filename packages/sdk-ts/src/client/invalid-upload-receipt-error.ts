// Raised when what the caller passes in to resume a sealed submit does not
// match the prepared material it claims to cover: an upload receipt whose
// fields differ from the prepared ciphertext, or an upload session that names
// an item the prepared seal does not contain. The sealed submit checks these
// before any network call, so a mismatched record is never published and a
// wrong item is never skipped. It surfaces this error as the `cause` of the
// `SubmitSealedError` it rejects with; it does not escape the submit directly.
//
// An answer of the gateway that is no receipt for the bytes it was sent is
// refused by the upload itself: `ResumableUploadError`, `INVALID_RECEIPT`.

/** An upload receipt or upload session passed in does not match the prepared item. */
export class InvalidUploadReceiptError extends Error {
  /** What failed to match. */
  readonly detail: string;

  constructor(detail: string) {
    super(`INVALID_UPLOAD_RECEIPT: ${detail}`);
    this.name = 'InvalidUploadReceiptError';
    this.detail = detail;
  }
}
