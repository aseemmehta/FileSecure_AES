// One error type for the whole library. UI code can look at `code`.
//
// Codes:
//   NOT_FSEC, BAD_VERSION, BAD_HEADER   the file is not a valid .fsec file
//   TRUNCATED                           the file is cut off
//   NEEDS_PASSWORD, NEEDS_KEY           wrong kind of secret for this file
//   WRONG_KEY_OR_CORRUPT                authentication failed (wrong secret OR changed file)
//   BAD_META, SIZE_MISMATCH             metadata problems
//   BAD_ARGUMENT, BAD_STATE, LIMIT      programming or limit errors
export class FsecError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'FsecError';
    this.code = code;
  }
}

export const MSG_WRONG_KEY = 'Wrong password or key, or the file was changed.';
