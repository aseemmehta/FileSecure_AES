// One error type for the whole library. UI code can look at `code`.
//
// Codes:
//   NOT_FSEC, BAD_VERSION, BAD_HEADER   the file is not a valid .fsec file
//   TRUNCATED                           the file is cut off
//   NEEDS_PASSWORD, NEEDS_KEY           wrong kind of secret for this file
//   WRONG_KEY_OR_CORRUPT                authentication failed (wrong secret OR changed file)
//   BAD_META, SIZE_MISMATCH             metadata problems
//   BAD_ARGUMENT, BAD_STATE, LIMIT      programming or limit errors
//   CANCELLED                           the user stopped the job
//   READ_ERROR, WRITE_ERROR, DISK_FULL  file access problems
//   TOO_BIG_FOR_BROWSER                 file is over the memory limit and there is no disk access
export class FsecError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'FsecError';
    this.code = code;
  }
}

export const MSG_WRONG_KEY = 'Wrong password or key, or the file was changed.';
