# FileSecure file format, version 1 (`.fsec`)

Status: v1, implemented in Phase 2 (`src/core/`). Checked against an independent Python implementation (`reference/fsec_ref.py`) and shared test vectors (`tests/vectors.json`).

## 1. Goals

- Encrypt and decrypt files **in the browser only**. The host never sees files, keys or passwords.
- Use only standard, tested parts: **AES-GCM** (128 or 256 bit), **PBKDF2-HMAC-SHA256**, **HKDF-SHA256**, all from the browser's Web Crypto API. No custom crypto.
- Work on big files by processing the file in **chunks**, so memory use stays small.
- Detect a wrong key, a changed file, reordered chunks and a cut-off file.
- Be simple enough that a third party can write a decryptor from this document (for example in Python).

## 2. Non-goals

- Hiding the file size (it is visible, plus a small fixed overhead).
- Hiding the AES size or the key mode (both are in the plain header).
- Protection against malware on the user's computer or a compromised browser.
- Key recovery. A lost password or key means the data is gone.
- Reading old FileSecure (Python) files.

## 3. Terms

- All numbers are **big-endian**.
- `||` means "join bytes".
- `KiB` = 1024 bytes, `MiB` = 1024 KiB.

## 4. File layout

```
[ header: 28 bytes ]
[ metadata_length: 4 bytes ]
[ metadata_chunk: metadata_length bytes ]
[ data_chunk 1 ] [ data_chunk 2 ] ... [ data_chunk N (final) ]
```

### 4.1 Header (28 bytes, plain text)

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | `magic` | `46 53 45 43` (ASCII `FSEC`) |
| 4 | 1 | `version` | `1` |
| 5 | 1 | `alg` | `1` = AES-128-GCM, `2` = AES-256-GCM |
| 6 | 1 | `key_mode` | `1` = password (PBKDF2), `2` = random key (HKDF) |
| 7 | 4 | `kdf_iterations` | PBKDF2 iterations if `key_mode` = 1, otherwise `0` |
| 11 | 1 | `chunk_log2` | Plain chunk size is `2^chunk_log2` bytes. Allowed: 16 to 26. Default: 22 (4 MiB). |
| 12 | 16 | `salt` | 16 random bytes from `crypto.getRandomValues`, new for every file |

Reader rules: reject the file if `magic` or `version` is wrong, if `alg`, `key_mode` or `chunk_log2` is outside the allowed values, if `key_mode` = 1 and `kdf_iterations` is below 600,000 or above 10,000,000, or if `key_mode` = 2 and `kdf_iterations` is not `0`. (The upper limit stops a bad file from freezing the page.)

### 4.2 Metadata chunk

- `metadata_length` (4 bytes) = length of the encrypted metadata chunk. Maximum 8,192.
- The metadata chunk is AES-GCM output: `ciphertext || 16-byte tag`.
- Plain text is UTF-8 JSON:

```json
{"v":1,"name":"photo.jpg","type":"image/jpeg","size":123456,"modified":1765900000000}
```

- `name`: original file name, at most 255 bytes in UTF-8.
- `type`: MIME type, may be an empty string.
- `size`: exact size of the original file in bytes.
- `modified`: last-modified time in milliseconds, may be omitted.

**Exact bytes.** Writers must emit compact JSON (no spaces), with keys in this order: `v`, `name`, `type`, `size`, `modified` (leave `modified` out if unknown). Non-ASCII characters are written as plain UTF-8, not as `\u` escapes. This makes test vectors byte-exact. Readers accept any valid JSON object that has the fields above.

### 4.3 Data chunks

- The original file is cut into pieces of `2^chunk_log2` bytes. Only the last piece may be shorter.
- The number of data chunks is `max(1, ceil(size / chunk_size))`. An **empty file still has one data chunk** with zero plain bytes (only the 16-byte tag). This is so that "cut-off file" can always be detected.
- Every data chunk is stored as `ciphertext || 16-byte tag`.
- A data chunk that is not the last must leave some data for the chunks after it. So a file whose size is an exact multiple of the chunk size ends with a **full-size last chunk**, never an extra empty one.
- All data chunks except the last have a stored length of exactly `chunk_size + 16` bytes. The last data chunk is **whatever bytes remain until the end of the file**. There are no per-chunk length fields.

## 5. Key derivation

One **fresh file key** is made for every file. The key length is 16 bytes for `alg` = 1 and 32 bytes for `alg` = 2.

### 5.1 Password mode (`key_mode` = 1)

1. Normalize the password with Unicode NFKC, then encode as UTF-8.
2. `file_key = PBKDF2-HMAC-SHA256(password, salt, kdf_iterations, key_length)`
3. Default `kdf_iterations` = **600,000**. The value is stored in the header, so we can raise it later without a new format version.

### 5.2 Random key mode (`key_mode` = 2)

1. The app creates a **master key** of random bytes, the same length as the AES key (16 or 32 bytes).
2. `file_key = HKDF-SHA256(ikm = master_key, salt = salt, info = "FSEC v1 file key", length = key_length)`
3. Text form shown to the user: hex in groups of 8 characters joined with `-`, then a final group of 4 hex characters = the first 2 bytes of `SHA-256(master_key)`. The check group catches typing mistakes. It is not secret and adds no security. Writers use lower-case hex. Readers accept upper or lower case and ignore spaces and dashes.

## 6. Nonce and authentication data

Because every file has its own fresh key, a simple counter nonce is safe.

- **Nonce (12 bytes)** = `00 00 00 00 || chunk_index` where `chunk_index` is an 8-byte number.
  - Metadata chunk uses index `0`.
  - Data chunks use indexes `1, 2, 3, ...`.
  - Maximum index is `2^32 - 1`. A writer must stop with an error before it passes this.
- **Additional authenticated data (AAD)** = `header (28 bytes) || kind` where `kind` is one byte:
  - `00` = metadata chunk
  - `01` = data chunk, not the last
  - `02` = data chunk, the last one
- The tag length is 128 bits (16 bytes).

What this gives us:
- Changing the header, or any chunk, makes decryption fail.
- Moving a chunk to another place fails (wrong nonce).
- Cutting the file short fails, because the new last chunk was sealed with `kind` = `01`, not `02`.
- Adding bytes after the end fails, because they become part of the last chunk and break its tag.

## 7. Encryption steps

1. Read `alg`, `key_mode` from the user's choice. Create `salt`. Build the 28-byte header.
2. Derive `file_key` (section 5).
3. Seal the metadata chunk (index 0, kind `00`). Write `header`, `metadata_length`, metadata chunk.
4. For each piece of the file, in order: seal it (index 1, 2, ..., kind `01`, or `02` for the last piece) and write it out **at once**. Do not keep earlier chunks in memory.
5. After the last chunk, close the output file.

## 8. Decryption steps

1. Read and check the header (section 4.1).
2. Derive `file_key` from the password or key.
3. Read `metadata_length`, then the metadata chunk. Open it (index 0, kind `00`).
   - If this fails, show: **"Wrong password or key, or the file was changed."** (Both cases look the same, by design.)
4. Check that `name` and `size` are valid (section 9).
5. Read data chunks in order. For chunk `i`, if no bytes remain after it, it is the last chunk and uses kind `02`, otherwise kind `01`. Open it and write the plain bytes out at once.
6. At the end, check that the total plain bytes written equals `size`. If not, mark the output as **failed** and tell the user.
7. If any chunk fails, **stop immediately**. Never give the user a half-decrypted file as if it were good (delete or clearly mark the partial output).

## 9. Safe file names

The stored `name` comes from the file, so it is **not trusted**. On decrypt, before saving:

- Remove any path parts (`/`, `\`, `..`) and control characters.
- Remove invisible direction-control characters (for example U+202E), which can make `photo<RLO>gpj.exe` look like `photoexe.jpg`.
- Replace the characters `< > : " | ? *` with `_`. Remove trailing dots and spaces. Prefix Windows device names (`CON`, `NUL`, `COM1`, and so on) with `_`.
- Replace names that are empty or only dots with `decrypted-file`.
- Limit to 255 bytes.
- Never let the name decide a folder. The user's save dialog decides where it goes.

## 10. Password policy (UI only, not part of the format)

This is checked when a user **encrypts**. It is never enforced when decrypting, because old files must stay readable.

- Minimum 14 characters, maximum 128. No forced "must have a symbol" rules (length matters more).
- Reject passwords found in a **local** list of common passwords. No network calls.
- Show a strength meter that runs locally. Require a good score before encrypting.
- Offer a "generate passphrase" button (random words).
- Show a clear warning: **no recovery if the password is lost.**
- Random key mode does not use this policy. The UI shows the key once and asks the user to save it before continuing.

## 11. Limits

| Item | Value |
|---|---|
| Default chunk size | 4 MiB (`chunk_log2` = 22) |
| Allowed chunk size | 64 KiB to 64 MiB |
| Overhead per data chunk | 16 bytes |
| Fixed overhead | 28 + 4 + metadata (about 100 to 400 bytes) |
| Max metadata chunk | 8,192 bytes |
| Max chunks per file | 2^32 - 1 |

## 12. Open items for later phases

- Done in Phase 2: test vectors (`tests/vectors.json`) and a Python reference (`reference/fsec_ref.py`) that can both encrypt and decrypt.
- A future version 2 may move to Argon2id for password hashing. The `version` byte and `kdf_iterations` field leave room for this.
