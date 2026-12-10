# Security and protocol notes

## Trust boundary

This is an experimental single-owner service. It assumes a trustworthy client computer, its OS, browser, extensions and installed dependencies. It also assumes storage follows the protocol while attempting to learn from its inputs. It has not undergone independent cryptographic review or a penetration test. Use disposable or non-sensitive data during evaluation.

The trusted client includes a loopback HTTP app and the browser. Plaintext goes between those two processes. The storage component is a separate FastAPI service that receives encrypted content and encrypted comparisons. Both processes share one OS account in the local demonstration. Use separate hosts and protected transport if evaluating isolation. Host administrators, malware or a compromised browser on the client can see secrets.

The launch fragment is a random 256-bit secret. JavaScript removes it from the address bar, retains it in tab session storage and adds it to a custom header for each local API call. The app checks host and origin and disallows framing and third-party scripts. Never share the link, put it in logs or expose the local app. The storage bearer token is a separate random 256-bit value. Storage persists its SHA-256 digest and sees the bearer in requests. Possession grants destructive access even without decryption keys.

## Railway and local portal

The portal sends its local API traffic to 127.0.0.1. Its trusted Python process authenticates to the configured HTTPS service. A private connection file contains the HTTPS origin and a random 256-bit bearer token. Keep it out of source control and support tickets. The service stores a digest and receives the bearer over HTTPS on authenticated requests. A service operator can observe the bearer, sizes, timing and record identifiers. The cloud has no built-in passphrase recovery.

Cloud setup holds a pending credential in memory during pairing. It expires on idle lock. The client checks an empty encrypted catalog before installing a key. The cloud key format includes the public HTTPS origin in its authenticated header. On unlock it verifies this header and rejects an alternate endpoint before sending credentials. Offline version-one keys remain separate. Cloud backup confidentiality still depends on your passphrase.

The cloud container runs one worker and checks for a writable persistent mount at /data. Its credential digest must match the original volume on every restart. Never replace a credential variable on a production volume without a tested migration. A fresh volume looks like a new installation. Protect the connection file, deployment branch, Railway account, backups and DNS. Use a private service network where possible. A public Railway domain does not add abuse protection. Set network and spending controls appropriate for your deployment.

## Client keys and payloads

- During setup, the client generates an independent 32-byte root and a Microsoft SEAL BFV secret key. Neither is sent to the storage service.
- A passphrase-derived wrapping key protects the client bundle using AES-256-GCM. Argon2id uses a random 16-byte salt, 64 MiB of memory, three passes and four lanes. The authenticated header includes the format identifier and salt. The encrypted bundle contains the API token, root and serialized BFV secret. For offline setup the bootstrap token file is removed after the wrapped key is installed. The cloud connection file remains under your control. Keep the client directory private even before setup.
- Each record has a random 128-bit ID. The client uses HMAC-SHA-256 as a pseudorandom function with separate versioned labels for search, content and metadata. The latter two include the record ID. AES-256-GCM uses a fresh random 96-bit nonce and binds the domain and ID as associated data. A ciphertext is nonce, encrypted bytes and 16-byte tag. JSON metadata contains title, kind, byte size, creation time, index scope, term count and ID. It is padded with spaces before encryption.
- Locking discards the active session and suppresses results from outstanding operations. Already submitted writes might complete. Python, the browser and the native library cannot guarantee erasure of all memory copies. Device swap, crash logs, browser extensions, saved passwords, downloads, exports and backups remain part of the security boundary.

## Homomorphic word comparison

The client normalizes words and derives a 128-bit fingerprint for each distinct term by truncating HMAC-SHA-256 under the search key. These fingerprints are never sent in the clear. Each fingerprint becomes eight 16-bit unsigned values, each shifted by one to reserve zero for padding. A block holds 512 fingerprints in 4,096 SIMD slots. The client encrypts each padded block with BFV. For each query word, the client repeats its eight values across all 512 positions and creates a fresh randomized BFV ciphertext.

The server uses Microsoft SEAL with polynomial modulus degree 4,096, the default BFV coefficient moduli checked at tc128, and prime plaintext modulus 65,537. The only operations are ciphertext subtraction, multiplication by a plaintext vector of independently random nonzero field elements and one modulus switch to reduce response size. No decryption, rotation or relinearization key is needed by the server.

For each slot the operation is equivalent to the following calculation on the underlying field elements.

```text
result[i] = (index[i] - query[i]) * random_nonzero[i]  mod 65537
```

Multiplication by a nonzero field element preserves zero. A fingerprint matches when all eight differences decrypt to zero at one aligned position. The client checks every block, combines occurrences of each query word across blocks and keeps records containing all requested words. It never compares stored plaintext terms or downloads a file automatically to decide a match. Repeated words in a query count once.

This is a limited homomorphic circuit. It supports whole-word equality. It does not perform arbitrary private computation, semantic ranking, private retrieval or verifiable search.

## Leakage and active attacks

- Storage observes the credential, client network address, operation timing, opaque IDs, record count, encrypted sizes and number of index blocks. Payload size reveals the original byte length after subtracting fixed framing. Each query reveals the number of distinct words. Large enough records and previous knowledge of file sizes may identify some files.
- Each search retrieves all encrypted catalog metadata and all encrypted comparisons. A hit and a miss have the same response length for the same index and term count. A subsequent download, opening a chat or deletion reveals which opaque record the user selected. Traffic correlation can reveal interests.
- Authenticated encryption detects modification of the payload or metadata and cross-record substitution. BFV ciphertexts are intentionally malleable. The decoder checks the wire layout, parameters, coefficient ranges, transparency and expected response framing. These checks cannot establish computation integrity. A malicious server could substitute valid ciphertexts, replay prior states, omit records, corrupt matches or use observed user actions as a side channel. This client gives no decryption acknowledgments, match feedback or noise-budget output to storage. Never add a remote decryption or validation endpoint.
- A correct service can also reject a search if another client modifies the record set between catalog listing and evaluation. Refresh and retry after concurrent writes settle.
- SQLite deletion is logical. Storage media and snapshots may retain earlier encrypted versions. Use managed backup retention and protect devices and filesystems. There is no built-in key rotation, multi-user access control, secure deletion, rollback protection, distributed rate limiting or recovery escrow.
- Before a real deployment, obtain an independent cryptography and application security review. Assess the native binding, dependency provenance, memory limits, network admission, lifecycle of keys and credentials, active attacks and backup recovery. Reindex and migrate explicitly before changing SEAL parameters, the serialized wire format or tokenizer.

## Storage API v1

All routes except `GET /health` require an `Authorization` header with the Bearer scheme and a 64-character lowercase hex credential. IDs are 32 lowercase hex characters. Use the supplied client to build frames. The client allows plaintext HTTP only for numeric loopback origins. Remote connections require verified HTTPS. Redirects are rejected.

| Request | Body and result |
| --- | --- |
| GET /health | Readiness response without vault data |
| PUT /v1/items/{id} | Two big-endian uint32 lengths for metadata and index, then encrypted metadata, concatenated BFV blocks and encrypted payload. Returns 201. IDs cannot be overwritten. |
| GET /v1/items | Sorted JSON list under `items`, containing `id`, base64 `meta` and the block count `blocks` |
| GET /v1/items/{id} | Raw AES-GCM payload |
| DELETE /v1/items/{id} | Removes the row and its index. Returns 204. |
| POST /v1/search | One to eight uncompressed 131,185-byte query frames. For every record in ID order, returns the 16-byte ID and a big-endian uint32 block count, then 65,649-byte result frames ordered by block and then query word. |

The implementation pins the uncompressed 4.4 serialization for both header levels. Incompatible builds are rejected. The client and server must use the same release. The API enforces size limits, a single search at a time and up to eight authenticated requests per worker. Use one storage worker per vault.

## Further reading

- [Microsoft SEAL security guidance](https://github.com/microsoft/SEAL/blob/main/SECURITY.md) on ciphertext authenticity and decryption outputs
- [Microsoft SEAL](https://github.com/microsoft/SEAL) on exact integer homomorphic arithmetic
- [SEAL-Python](https://pypi.org/project/seal-python/4.4.0/) for the third-party Python binding
- [RFC 9106, section 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4) for Argon2id parameter recommendations
- [Cryptography authenticated encryption documentation](https://cryptography.io/en/stable/hazmat/primitives/aead/) for AES-GCM, nonces and associated data
