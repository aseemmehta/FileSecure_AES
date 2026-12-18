// Turns library error codes into short messages for people.
const MESSAGES = {
  CANCELLED: 'Cancelled. Nothing was saved.',
  WRONG_KEY_OR_CORRUPT: 'Wrong password or key, or the file was changed.',
  NOT_FSEC: 'This is not a FileSecure (.fsec) file.',
  BAD_VERSION: 'This file was made by a newer version of FileSecure and cannot be opened here.',
  BAD_HEADER: 'This file is damaged and cannot be opened.',
  BAD_META: 'This file is damaged and cannot be opened.',
  TRUNCATED: 'This file is incomplete or damaged.',
  SIZE_MISMATCH: 'This file is incomplete or damaged.',
  NEEDS_PASSWORD: 'This file needs a password.',
  NEEDS_KEY: 'This file needs a key, not a password.',
  DISK_FULL: 'There is not enough free disk space for the result. Free some space and try again.',
  WRITE_ERROR: 'Could not write the result file. Check that you have permission and free space, then try again.',
  READ_ERROR: 'The file could not be read. It may have been moved, changed or deleted.',
  LIMIT: 'This file is too large for this format.',
  UNEXPECTED: 'Something went wrong. Please try again.',
};
// These messages are already written for people and contain the exact detail we need.
const USE_ORIGINAL = new Set(['BAD_KEY_TEXT', 'TOO_BIG_FOR_BROWSER']);

export function userMessage(err) {
  const code = err?.code;
  if (USE_ORIGINAL.has(code) && err.message) return err.message;
  return MESSAGES[code] ?? MESSAGES.UNEXPECTED;
}
export const isCancel = (err) => err?.code === 'CANCELLED';
