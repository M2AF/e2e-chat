# Vault Chat protocol, v1

Status: draft for phase 0.2. Step 0.4 reviews it and step 0.5 folds in the accepted findings.
`docs/PLAN.md` §1–3 and `AGENTS.md` are the source of truth. Wherever this document says
**proposed**, the value or mechanism is a starting point that the implementing step (1.1 or
2.1) confirms. Anything undecided is listed under [Open questions](#14-open-questions), not
settled here.

Keywords MUST, MUST NOT, SHOULD and MAY have their RFC 2119 meaning.

---

## 1. Cryptography

### 1.1 MLS

| Item | Value |
| --- | --- |
| Protocol | MLS 1.0, RFC 9420 |
| Implementation | `openmls` with the `openmls_rust_crypto` provider (pure Rust, no OpenSSL) |
| Ciphersuite | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, code point **0x0001**. The only suite. Peers MUST reject KeyPackages, Welcomes and GroupInfos that use any other suite |
| Credential type | `BasicCredential` (see §3.3 for how it is bound to the user's identity key) |
| Application messages | Always `PrivateMessage` |
| Handshake messages | See [OQ-4](#14-open-questions) |
| Ratchet tree | Carried in the Welcome with the `ratchet_tree` extension. The server never stores the tree |
| Padding | `PrivateMessage` padded to a multiple of `MLS_PADDING_BLOCK` bytes so ciphertext sizes leak less |
| Out-of-order tolerance | `MLS_OUT_OF_ORDER_TOLERANCE`, `MLS_MAX_FORWARD_DISTANCE` (OpenMLS sender-ratchet config) |
| Past epochs kept for decryption | `MLS_MAX_PAST_EPOCHS` |

All MLS crypto (HPKE, AEAD, KDF, signatures) goes through the `openmls_rust_crypto` provider.
The device-link channel (§9) also uses the provider's HPKE and HKDF, so it adds no new crypto
crate.

### 1.2 Primitives outside MLS (AGENTS.md rule 4)

These are the only crypto crates the client and server may use directly. Adding any other one
needs Opus plus a DeepSeek Pro review.

| Use | Crate | Notes |
| --- | --- | --- |
| Local database encryption | SQLCipher via `rusqlite` | Whole-file encryption of the client store. The SQLCipher crypto backend on Windows is [OQ-1](#14-open-questions) |
| Local database key storage | `keyring` | Holds the 256-bit DB key in the OS keychain (Windows Credential Manager). Not a crypto primitive, but it guards one |
| Random bytes (DB key, ids, nonces, tokens) | `getrandom` (OS CSPRNG) | Already in the tree through `openmls_rust_crypto` |
| Safety-number hash | `sha2` (RustCrypto SHA-512) | Already in the tree through `openmls_rust_crypto` |
| Signatures outside MLS (device list, auth challenge, registration proof) | Ed25519 through the `openmls_rust_crypto` provider's sign/verify. On the server, `ed25519-dalek`, the same implementation the provider uses | No new implementation |
| Session-token hashing on the server | `sha2` (SHA-256) | |
| Wiping secrets in memory | `zeroize` | Not a primitive. Used on the DB key and on link secrets |

Step 5.2 records the audit status of each crate above, with links. The list of who audited
what is not settled yet: see [OQ-2](#14-open-questions).

### 1.3 Keys a device holds

| Key | Type | Created | Leaves the device? |
| --- | --- | --- | --- |
| Identity key `IK` | Ed25519 | At sign-up, on the first device | Never unencrypted. Whether a linked device gets an encrypted copy is [OQ-3](#14-open-questions) |
| Device signature key `DSK` | Ed25519 | Per device | Never. This is the MLS leaf signature key |
| KeyPackage HPKE init keys | X25519 | Per KeyPackage | Never. Private halves live in the local store until used |
| MLS group secrets | per epoch | OpenMLS | Never |
| Local DB key | 256 random bits | First launch | Never. Kept only in the OS keychain |
| Session token | 256 random bits | Server, per session | Sent only to the server it came from, in a header |

---

## 2. Transport and encoding

- **TLS:** HTTPS and WSS only, TLS 1.3, `rustls` on both sides. The client talks only to the
  one server URL the user configured (AGENTS.md rule 6). Plain HTTP for a local dev server is
  [OQ-5](#14-open-questions).
- **Base path:** every REST route lives under `/v1/`. The WebSocket is `/v1/ws`.
- **Bodies:** JSON (`application/json`, UTF-8). `crates/proto` defines one serde type per body.
- **Version field:** every request body, response body and WebSocket frame has `"v": 1`
  (`PROTO_VERSION`). A server that gets any other `v` replies `400 UNSUPPORTED_VERSION`. A
  client that gets an unknown `v` fails closed and shows an "update the app" error.
- **Compatibility inside v1:** new *optional* fields may be added. Receivers ignore unknown
  JSON fields. Renaming or removing a field, or changing what it means, needs `v: 2` and a
  `/v2/` path.
- **Binary fields** (MLS messages, KeyPackages, public keys, signatures): base64url without
  padding, in fields whose names end in `_b64`.
- **Ids:** `user_id`, `device_id` and `group_id` are random UUIDv4s, generated on the client,
  written as lowercase hyphenated strings. The MLS `GroupId` is the UUID's 16 raw bytes.
  `queue_id` is a server-assigned `u64` that rises within each device's queue.
- **Times:** integers, Unix milliseconds UTC, in fields named `*_ms`.
- **Signed and encrypted structures** (§3.2, §3.3, §6.1, §9) are serialized with the TLS
  presentation language (`tls_codec`, the same codec OpenMLS uses), so every signature covers
  exact bytes. JSON is only the outer envelope. Each signed structure starts with an ASCII
  domain-separation label, so a signature for one purpose can't be replayed for another.

---

## 3. Identity

### 3.1 Usernames

A unique handle the server stores in plaintext (PLAN §2). **Proposed:** `^[a-z0-9_]{3,32}$`,
compared after lowercasing (`USERNAME_MIN_LEN`, `USERNAME_MAX_LEN`). Rules on changing or
reusing usernames are [OQ-6](#14-open-questions).

### 3.2 Device list

Each user has one signed device list, the root of trust for their devices.

```
struct {
  opaque label<V> = "VaultChat v1 DeviceList";
  opaque user_id[16];
  opaque identity_key[32];          // Ed25519 public IK
  uint64 version;                   // goes up by 1 with each change
  uint64 issued_at_ms;
  DeviceEntry devices<V>;
} DeviceList;

struct {
  opaque device_id[16];
  opaque signature_key[32];         // Ed25519 public DSK, the MLS leaf key
  uint64 added_at_ms;
} DeviceEntry;

struct { DeviceList list; opaque signature<V>; } SignedDeviceList;   // signed by IK
```

The list holds no device names, so the server can't see them. See [OQ-7](#14-open-questions).

### 3.3 MLS credential binding

- A device's `BasicCredential.identity` is the 40 bytes
  `"vault-v1" || user_id(16) || device_id(16)`.
- The leaf's signature key MUST be the `signature_key` for that `device_id` in the user's
  current `SignedDeviceList`.
- **Leaf validation:** before a client accepts a KeyPackage, a Welcome, or a commit that adds
  or updates a leaf, it MUST:
  1. parse the credential identity,
  2. fetch the user's `SignedDeviceList`,
  3. check the list signature against the identity key it has **pinned** for that `user_id`
     (trust on first use, then pinned),
  4. check that `version` is not lower than the last version it saw,
  5. check that the leaf signature key matches the device entry.

  If any check fails, the client rejects the message and doesn't process it (rule 9). If the
  only failure is that the identity key differs from the pin, the client follows the key-change
  handling in §10.3.

---

## 4. Sign-up

1. The device generates `IK`, `DSK`, `user_id` and `device_id`, and stores them in the
   encrypted local store.
2. It builds `SignedDeviceList{version: 1, devices: [this device]}`, signed with `IK`.
3. It generates `KEY_PACKAGE_BATCH_SIZE` KeyPackages (suite 0x0001, credential from §3.3,
   lifetime `KEY_PACKAGE_LIFETIME`).
4. It signs a registration proof with `DSK`:
   ```
   struct {
     opaque label<V> = "VaultChat v1 Register";
     opaque server_origin<V>;        // e.g. "https://chat.example.org"
     opaque username<V>;
     opaque user_id[16]; opaque device_id[16];
     opaque identity_key[32]; opaque signature_key[32];
     uint64 timestamp_ms;
   } RegisterProof;
   ```
5. `POST /v1/accounts` with `{v, username, user_id, device_id, identity_key_b64,
   signature_key_b64, device_list_b64, device_list_signature_b64, proof_b64, timestamp_ms,
   key_packages_b64: [...]}`.
6. The server checks the username rules, that the ids are unused, the list signature (`IK`),
   the proof signature (`DSK`), that `timestamp_ms` is within `REGISTER_CLOCK_SKEW` of its own
   clock, and each KeyPackage (§5.1). Then it stores the account and replies `201 {v}`.
   The device then authenticates (§4.1).

There are no passwords, phone numbers or emails. Losing every device means losing the account
(see [OQ-8](#14-open-questions)).

### 4.1 Challenge-response auth

1. `POST /v1/auth/challenge {v, user_id, device_id}` returns
   `200 {v, challenge_id, nonce_b64 (32 bytes), expires_at_ms}`. The challenge lives for
   `AUTH_CHALLENGE_TTL` and can be used once. The server replies the same way for unknown
   devices and fails later, so this endpoint can't be used to enumerate devices.
2. The device signs with `DSK`:
   ```
   struct {
     opaque label<V> = "VaultChat v1 Auth";
     opaque server_origin<V>;
     opaque challenge_id[16]; opaque nonce[32];
     opaque user_id[16]; opaque device_id[16];
     uint64 expires_at_ms;
   } AuthChallenge;
   ```
3. `POST /v1/auth/session {v, challenge_id, signature_b64}` returns
   `200 {v, token, expires_at_ms}` once the signature checks out against the `DSK` in the
   user's current device list. A revoked device gets `401 DEVICE_REVOKED`.
4. Every authenticated request sends `Authorization: Bearer <token>`. The token is 32 random
   bytes in base64url, valid for `SESSION_TTL`. The server stores only `SHA-256(token)`. When
   the token expires (`401 TOKEN_EXPIRED`), the client runs the challenge again. There is no
   refresh token.

Binding `server_origin` stops a malicious server from relaying a challenge to another server.

---

## 5. KeyPackages

### 5.1 Upload

`POST /v1/devices/me/key-packages {v, key_packages_b64: [...]}` returns
`200 {v, stored, total}`. The server SHOULD parse each KeyPackage (it is public data) and
reject it with `400 INVALID_KEY_PACKAGE` if the suite isn't 0x0001, the credential identity
doesn't match the uploading device, the leaf signature key isn't that device's `DSK`, or the
lifetime has run out. Each device keeps at most `KEY_PACKAGE_MAX_STORED` KeyPackages on the
server.

`GET /v1/devices/me/key-packages/count` returns `200 {v, count}`. A client tops up to
`KEY_PACKAGE_BATCH_SIZE` when the count drops below `KEY_PACKAGE_LOW_WATERMARK`. The server
deletes expired KeyPackages.

### 5.2 Claim (single use)

`POST /v1/users/{user_id}/key-packages/claim {v}` returns
`200 {v, key_packages: [{device_id, key_package_b64}], missing_device_ids: [...]}`, with one
KeyPackage for each device in the target's current device list. The server **deletes** each
returned KeyPackage in the same transaction, so a KeyPackage is never handed out twice. If no
device has one left, it returns `409 NO_KEY_PACKAGES`. A device can claim its own user's
KeyPackages, which is how it adds its other devices.

Claims are rate-limited per requester and per target (`RL_KP_CLAIM_PER_TARGET`,
`RL_KP_CLAIM_PER_DEVICE`), so nobody can drain someone else's supply. The claiming client MUST
validate every KeyPackage (§3.3) before it uses one. Whether there is a "last resort"
KeyPackage is [OQ-9](#14-open-questions).

---

## 6. Groups

A **1:1 chat is a 2-user MLS group** that holds every device of both users. A group chat is
the same thing with more users. Each device is its own leaf.

### 6.1 Application content (inside MLS)

The plaintext of every MLS application message is a TLS-serialized `AppContent`. The server
never sees it.

```
struct {
  uint16 version = 1;
  opaque message_id[16];        // random, chosen by the client, never shown to the server
  uint64 sent_at_ms;
  ContentBody body;
} AppContent;

enum { text(1), receipt(2), group_meta(3), (65535) } ContentType;

struct {
  ContentType type;
  select (type) {
    case text:       opaque utf8<V>;                      // at most MAX_TEXT_BYTES
    case receipt:    ReceiptKind kind; opaque message_ids<V>;   // ids of 16 bytes each
    case group_meta: opaque title<V>;                     // at most MAX_GROUP_TITLE_BYTES
  };
} ContentBody;

enum { delivered(1), read(2), (255) } ReceiptKind;
```

- The sender's identity comes from the authenticated MLS sender leaf, never from the content.
- Delivery and read receipts are encrypted application messages, so the server can't tell them
  apart from text, apart from their size. A client MAY turn off sending read receipts; delivered
  receipts are always sent.
- Receivers MUST drop a message whose `ContentType` they don't know and record a
  decryption/parse failure. They must never show raw bytes.

### 6.2 Create

1. The client creates the OpenMLS group locally (epoch 0, `group_id` = new UUID).
2. `POST /v1/groups {v, group_id}` returns `201 {v, epoch: 0}`. The server records the creating
   device as the only member. An existing `group_id` gets `409 GROUP_EXISTS`.
3. The client claims KeyPackages (§5.2) for every member user, its own user included (for its
   other devices), and validates them.
4. It builds one commit with Add proposals for all of those leaves, plus a Welcome. It submits
   them as a commit at epoch 0 (§6.4). For a group, it then sends a `group_meta` application
   message at epoch 1.

### 6.3 Add, remove, update

| Operation | MLS action | Routing change sent with the commit |
| --- | --- | --- |
| Add a user | Claim and validate KeyPackages, Add for each device, commit plus Welcome | `added_device_ids` |
| Remove a user | Remove every leaf of that user, commit | `removed_device_ids` |
| Add your own newly linked device | Add, commit plus Welcome (§9) | `added_device_ids` |
| Remove your own revoked device | Remove that leaf, commit | `removed_device_ids` |
| Update (rotate keys) | Empty or self-update commit, which gives post-compromise security | none |

When a client gets a commit, it re-checks every added or updated leaf (§3.3). If one fails, it
doesn't merge the commit, records a failure for that group, and raises a `decryption_failed`
event. How often a client runs Update is `MLS_UPDATE_INTERVAL` ([OQ-10](#14-open-questions)).
Who may add or remove members is [OQ-11](#14-open-questions). Leaving a group yourself is
[OQ-12](#14-open-questions).

### 6.4 Commit ordering (epoch check)

`POST /v1/groups/{group_id}/commits`

```json
{ "v": 1, "submission_id": "<uuid>", "epoch": 4,
  "commit_b64": "...", "welcome_b64": "... or null",
  "added_device_ids": ["..."], "removed_device_ids": ["..."] }
```

- `epoch` is the epoch the commit was **built in**. The server holds `current_epoch` for each
  group and, in one serialized transaction:
  - if the sender device isn't a member, returns `403 NOT_GROUP_MEMBER`;
  - if `epoch != current_epoch`, returns `409 STALE_EPOCH {v, current_epoch}` and stores
    nothing;
  - otherwise sets `current_epoch += 1`, queues `commit_b64` for every member device except
    the sender (removed devices included, so they learn they were removed), queues
    `welcome_b64` for each added device, applies the routing change, and returns
    `200 {v, epoch: current_epoch}`.
- The sender merges its pending commit **only** after a 200. After a 409 it clears the pending
  commit, fetches and processes its queue until it reaches `current_epoch`, rebuilds the
  commit, and retries. It gives up after `COMMIT_MAX_RETRIES` and shows a `STALE_EPOCH` error.
- `submission_id` makes retries idempotent. If the server sees the same id again within
  `SUBMISSION_ID_TTL`, it returns the first result.
- The server can't check that the routing change matches the commit, because it can't read
  MLS. See [OQ-4](#14-open-questions).

### 6.5 Application messages

`POST /v1/groups/{group_id}/messages {v, submission_id, epoch, message_b64}` returns
`202 {v, accepted_at_ms}`. The rules are the same as for commits: the sender must be a member,
and `epoch` must equal `current_epoch` or the server returns `409 STALE_EPOCH`. In that case
the client catches up, encrypts again in the new epoch, and resends. The server queues the
message for every member device except the sender. The sender's other devices get it as
members of the group.

---

## 7. Delivery: per-device queues

- Each device has one queue. An entry is
  `{queue_id, group_id, kind: "welcome" | "commit" | "application", message_b64,
  received_at_ms}`. Entries carry no sender id; recipients learn the sender from MLS.
- **WebSocket** `GET /v1/ws` (upgrade). The first client frame MUST be
  `{"v":1,"type":"auth","token":"..."}` and must arrive within `WS_AUTH_TIMEOUT`. The token
  never goes in the URL, because URLs get logged. After that:
  - server → `{"v":1,"type":"ready"}`, then
    `{"v":1,"type":"entries","entries":[...]}` in `queue_id` order: first the backlog, then
    new entries as they arrive.
  - client → `{"v":1,"type":"ack","queue_ids":[...]}`.
  - server → `{"v":1,"type":"error","code":"..."}`, then it closes the socket.
  - Keep-alive uses WebSocket ping and pong frames. The server closes the socket when the
    session token expires.
- **REST fallback:** `GET /v1/queue?after=<queue_id>&limit=<n>` returns
  `200 {v, entries, more}` (`limit` ≤ `QUEUE_FETCH_MAX`). `POST /v1/queue/ack {v, queue_ids}`
  returns `200 {v, deleted}`.
- **Ack and deletion:** a device acks an entry once it has handled it: it decrypted and stored
  the message, or recorded a permanent failure. Acked entries are deleted. A message is gone
  from the server once every device it was queued for has acked it. Any entry still there
  after `QUEUE_RETENTION` (**30 days**) is deleted, acked or not.
- A device may only fetch and ack its own queue. Ids from another device's queue return
  `404`, so it can't learn whether they exist.
- **Processing order:** a client handles entries in `queue_id` order for each group. A commit
  or application message for a future epoch waits until the commits before it are processed.
  If processing can't continue, the entry is recorded as failed and acked.

---

## 8. Directory

| Route | Returns |
| --- | --- |
| `GET /v1/users/by-username/{username}` | `{v, user_id, username, identity_key_b64, device_list_b64, device_list_signature_b64}` or `404 USER_NOT_FOUND` |
| `GET /v1/users/{user_id}` | Same as above |
| `PUT /v1/accounts/me/device-list` | Body `{v, device_list_b64, device_list_signature_b64}`. The new `version` MUST be the stored version + 1, otherwise `409 DEVICE_LIST_CONFLICT`. The identity key MUST NOT change |
| `DELETE /v1/devices/{device_id}` | Revokes a device of the caller's own account (§9.3) |

Lookups are rate-limited (`RL_LOOKUP_PER_DEVICE`) so usernames are harder to enumerate.

---

## 9. Multiple devices

### 9.1 Link (QR code and code compare)

The **existing device E** shows a QR code. The **new device N** scans it, or the user pastes
it as text: see [OQ-13](#14-open-questions).

1. E creates an ephemeral HPKE key pair (`kE`, suite 0x0001 HPKE) and a 16-byte `link_secret`.
   It calls `POST /v1/link-sessions {v}`, which returns `201 {v, link_id, expires_at_ms}`
   (`LINK_SESSION_TTL`).
2. E shows `vaultlink:1?s=<server_origin>&l=<link_id>&k=<kE_pub_b64>&x=<link_secret_b64>` as a
   QR code.
3. N generates its own `DSK`, `device_id` and KeyPackages. It HPKE-seals to `kE_pub`, with
   `info = "VaultChat v1 Link" || link_id`:
   `LinkRequest{link_secret, device_id, signature_key, device_label, kN_pub,
   key_packages<V>}`. `kN` is N's own ephemeral HPKE key. N posts the result to
   `POST /v1/link-sessions/{link_id}/request` (no auth; the `link_id` works as a capability).
4. E fetches it (`GET /v1/link-sessions/{link_id}/request`, authenticated as E), opens it, and
   checks `link_secret`. If it is wrong, E aborts.
5. Both devices compute
   `code = HKDF-SHA256(ikm = link_secret, info = "VaultChat v1 LinkCode" || kE_pub || kN_pub
   || signature_key)` and show it as `LINK_CODE_DIGITS` decimal digits. The user compares the
   two codes on screen. If they don't match, or the user cancels, the session is deleted.
6. Once the user confirms on E, E:
   - adds N to the device list (`version + 1`), signs it with `IK`, and uploads it (§8);
   - HPKE-seals `LinkResponse{user_id, username, identity_key, device_list}` to `kN_pub` and
     posts it to `POST /v1/link-sessions/{link_id}/response`. Whether the response also
     carries an encrypted copy of `IK` is [OQ-3](#14-open-questions);
   - uses the KeyPackages from step 3 to commit Add(N) to every group E belongs to (§6.3).
     E does not upload N's KeyPackages; N uploads its own after it authenticates.
7. N fetches the response, checks the device list against `identity_key`, pins it,
   authenticates (§4.1), uploads a full KeyPackage batch, and processes the Welcomes in its
   queue.

The server only ever holds sealed blobs for the link session and deletes the session when it
completes or expires. **N gets no message history.** MLS gives it the keys only from the epoch
it joins. Contacts' clients see the new leaf through §3.3 validation. A new device of a
contact does not count as an identity-key change ([OQ-14](#14-open-questions)).

### 9.2 Device list on contacts' clients

Clients refetch a contact's device list whenever a commit adds or updates a leaf for a device
they don't know, and periodically (`DEVICE_LIST_REFRESH`).

### 9.3 Revoke

From another device of the same account:

1. Remove the device from the device list, sign the list, and upload it (§8).
2. `DELETE /v1/devices/{device_id}`: the server ends that device's sessions and deletes its
   queue, its KeyPackages, its group routing entries and its pending link sessions.
3. Commit Remove(leaf) in every group (§6.3).

A device can't revoke itself while it is the only device on the account.

---

## 10. Safety numbers

### 10.1 Construction

The same construction as Signal's published "numeric fingerprint", over identity keys:

```
fp(user) = SHA-512 iterated SAFETY_NUMBER_ITERATIONS times:
    h0 = SHA-512( uint16_be(SAFETY_NUMBER_VERSION) || identity_key(32) || user_id(16) )
    h(i+1) = SHA-512( h(i) || identity_key )
digits(fp) = for each of the first 6 five-byte chunks of fp (30 bytes):
                 uint40_be(chunk) mod 100000, zero-padded to 5 digits
```

- The safety number for users A and B is `digits(fp(A)) || digits(fp(B))`, ordered by
  `user_id` bytes (lower first), so both sides see the same 60 digits. It is shown as
  12 groups of 5 digits.
- The QR payload is `uint16_be(SAFETY_NUMBER_VERSION) || fp(lower)[0..32] ||
  fp(higher)[0..32]`. It holds only hashes of public keys.
- Proposed values: `SAFETY_NUMBER_VERSION = 1` (the label of this construction) and
  `SAFETY_NUMBER_ITERATIONS = 5200` (Signal's value).
- The number covers the **identity keys** only, not individual devices. Device keys are
  covered because the identity key signs the device list (§3.3).

### 10.2 Verified state

The verified state is stored only in the local encrypted store, keyed by `(user_id,
identity_key)`. The server never learns it. To mark a contact verified, the UI sends back the
number it displayed. The core marks the contact verified only if that number is still current
(see `markVerified` in `contract.ts`).

### 10.3 Key change

If a contact's identity key for a known `user_id` differs from the pinned key (in a device list,
KeyPackage or leaf), the client:

1. Rejects leaves signed under the new key (rule 9) and records the event.
2. Sets the contact's state to `key_changed`. If the contact was verified, the verified state
   is cleared. It never goes back to "verified" without a fresh `markVerified`, and is never
   reset silently.
3. Adds a system message to every chat with that user and emits `key_changed`.

v1 has no API that changes the identity key for a `user_id`, so a change means one of two
things: the server is lying, or the account was rebuilt by some path that is still an open
question. How the user accepts a new key and goes on chatting is
[OQ-15](#14-open-questions).

---

## 11. Errors

Every non-2xx response has the body `{"v":1,"error":{"code":"<CODE>","message":"<text>", ...}}`.
`message` is plain English for logs and debugging. It MUST NOT contain request bodies, tokens,
keys or ciphertext (rule 7).

| HTTP | Code | When | Extra fields | Client action |
| --- | --- | --- | --- | --- |
| 400 | `MALFORMED` | JSON, base64 or TLS decoding failed | `field?` | Bug: report and drop |
| 400 | `UNSUPPORTED_VERSION` | `v` is not 1 | `supported: [1]` | Show "update the app" |
| 400 | `INVALID_USERNAME` | Username breaks §3.1 | | Show a validation message |
| 400 | `INVALID_KEY_PACKAGE` | §5.1 checks failed | `index` | Regenerate the KeyPackages |
| 400 | `INVALID_SIGNATURE` | Device-list or registration signature is bad | | Fail closed |
| 401 | `UNAUTHENTICATED` | No token, or the token is unknown | | Re-authenticate |
| 401 | `TOKEN_EXPIRED` | Token past `SESSION_TTL` | | Re-authenticate |
| 401 | `CHALLENGE_FAILED` | Challenge unknown, used, expired, or the signature is wrong | | Ask for a new challenge |
| 401 | `DEVICE_REVOKED` | Device is no longer in the device list | | Wipe local keys, then go back to onboarding |
| 403 | `NOT_GROUP_MEMBER` | Sender device is not in the group's routing | | Mark the chat unusable |
| 403 | `FORBIDDEN` | Any other authorization failure, e.g. revoking another user's device | | Report |
| 404 | `USER_NOT_FOUND` | Username or user id is unknown | | Show "no such user" |
| 404 | `NOT_FOUND` | Group, link session or queue entry not found, or not yours | | |
| 409 | `USERNAME_TAKEN` | Sign-up with a username already in use | | Ask for another |
| 409 | `ID_CONFLICT` | `user_id` or `device_id` is already in use | | Generate new ids and retry |
| 409 | `GROUP_EXISTS` | `group_id` is already in use | | Generate a new id and retry |
| 409 | `STALE_EPOCH` | Commit or message built for an epoch other than `current_epoch` | `current_epoch` | Fetch, merge, retry (§6.4) |
| 409 | `NO_KEY_PACKAGES` | No device of the target has a KeyPackage left | | Tell the user, try later |
| 409 | `DEVICE_LIST_CONFLICT` | Device list `version` isn't stored + 1, or the identity key changed | `current_version` | Refetch and re-sign |
| 410 | `LINK_EXPIRED` | Link session expired or completed | | Start again |
| 413 | `PAYLOAD_TOO_LARGE` | Over a size limit (§12) | `limit` | Drop it and tell the user |
| 429 | `RATE_LIMITED` | Over a rate limit (§12) | `retry_after_ms`, plus a `Retry-After` header | Back off |
| 500 | `INTERNAL` | Server fault (the body never has details) | | Retry with backoff |
| 503 | `UNAVAILABLE` | Shutting down or overloaded | | Retry with backoff |

---

## 12. Limits (named parameters)

These names go in `crates/proto` as constants (or into server config where marked). The values
are **proposed defaults** that step 2.1 confirms. `QUEUE_RETENTION` is fixed by PLAN §3.

| Parameter | Proposed | Meaning |
| --- | --- | --- |
| `PROTO_VERSION` | 1 | Wire version |
| `MAX_REQUEST_BYTES` | 256 KiB | Any HTTP body |
| `MAX_MLS_MESSAGE_BYTES` | 64 KiB | One commit, Welcome or application message |
| `MAX_TEXT_BYTES` | 16 KiB | UTF-8 text in `AppContent` (checked by the client) |
| `MAX_GROUP_TITLE_BYTES` | 256 | `group_meta` title (checked by the client) |
| `MLS_PADDING_BLOCK` | 256 B | `PrivateMessage` padding |
| `MLS_OUT_OF_ORDER_TOLERANCE` | 5 | OpenMLS sender-ratchet setting |
| `MLS_MAX_FORWARD_DISTANCE` | 1000 | OpenMLS sender-ratchet setting |
| `MLS_MAX_PAST_EPOCHS` | 3 | Old epochs kept for late messages |
| `MLS_UPDATE_INTERVAL` | [OQ-10](#14-open-questions) | Self-update cadence |
| `MAX_GROUP_DEVICES` | 200 | Leaves in one group (server config) |
| `MAX_DEVICES_PER_USER` | 5 | Entries in a device list (server config) |
| `USERNAME_MIN_LEN` / `USERNAME_MAX_LEN` | 3 / 32 | §3.1 |
| `KEY_PACKAGE_BATCH_SIZE` | 100 | Uploaded at sign-up and when topping up |
| `KEY_PACKAGE_LOW_WATERMARK` | 20 | Top up below this count |
| `KEY_PACKAGE_MAX_STORED` | 200 | Per device on the server |
| `KEY_PACKAGE_LIFETIME` | 90 days | KeyPackage `lifetime` extension |
| `REGISTER_CLOCK_SKEW` | 5 min | §4 step 6 |
| `AUTH_CHALLENGE_TTL` | 60 s | §4.1 |
| `SESSION_TTL` | 1 h | §4.1 |
| `WS_AUTH_TIMEOUT` | 10 s | §7 |
| `QUEUE_RETENTION` | **30 days** | §7 (fixed) |
| `QUEUE_FETCH_MAX` | 500 | Entries per fetch or WebSocket batch |
| `MAX_QUEUE_ENTRIES_PER_DEVICE` | 10 000 | Above this, new submissions for that device get 429 |
| `SUBMISSION_ID_TTL` | 24 h | §6.4 |
| `COMMIT_MAX_RETRIES` | 5 | §6.4 (client) |
| `LINK_SESSION_TTL` | 10 min | §9.1 |
| `LINK_CODE_DIGITS` | 6 | §9.1 |
| `DEVICE_LIST_REFRESH` | 24 h | §9.2 (client) |
| `SAFETY_NUMBER_VERSION` | 1 | §10.1 |
| `SAFETY_NUMBER_ITERATIONS` | 5200 | §10.1 |
| `RL_REGISTER_PER_IP` | 5 / hour | Sign-up. IPs are kept in memory only and never stored |
| `RL_CHALLENGE_PER_DEVICE` | 30 / hour | §4.1 |
| `RL_LOOKUP_PER_DEVICE` | 60 / hour | §8 |
| `RL_KP_CLAIM_PER_DEVICE` | 60 / hour | §5.2, total for the claiming device |
| `RL_KP_CLAIM_PER_TARGET` | 10 / hour | §5.2, one claimer against one target user |
| `RL_SEND_PER_DEVICE` | 120 / min | §6.4 and §6.5 together |
| `RL_LINK_PER_ACCOUNT` | 5 / hour | §9.1 |

---

## 13. What the server stores

### 13.1 Stored

| Table (logical) | Columns |
| --- | --- |
| accounts | `user_id`, `username`, `identity_key`, `created_at_ms` |
| devices | `device_id`, `user_id`, `signature_key`, `created_at_ms`, `revoked` |
| device_lists | `user_id`, `version`, signed bytes, signature |
| key_packages | `id`, `device_id`, opaque KeyPackage bytes, `expires_at_ms`. Deleted when claimed |
| groups | `group_id`, `current_epoch`, `created_at_ms` |
| group_members | `group_id`, `device_id` (routing only) |
| queue | `queue_id`, `device_id`, `group_id`, `kind`, opaque MLS bytes, `received_at_ms` |
| submissions | `submission_id`, `device_id`, result, `expires_at_ms` |
| auth_challenges | `challenge_id`, `device_id`, `nonce`, `expires_at_ms` (single use) |
| sessions | `SHA-256(token)`, `device_id`, `expires_at_ms` |
| link_sessions | `link_id`, `user_id`, sealed request and response blobs, `expires_at_ms` |

This is exactly the metadata PLAN §2 admits to: usernames, devices, group membership, sizes and
timing. The server also sees IP addresses in memory, for rate limits and TLS.

### 13.2 Never stored, logged or derived

- Plaintext of any message, receipt, group title or link payload.
- Private keys of any kind: `IK`, `DSK`, HPKE init keys, link ephemeral keys, the local DB key.
- MLS group secrets, epoch secrets, ratchet trees, or any decryption code path.
- Session tokens in the clear. Only hashes are stored, and tokens are never logged.
- Contact lists, verified states, safety numbers, device names, read state.
- IP addresses, User-Agent strings or any other client fingerprint, on disk or in logs.
- Request or response bodies in logs. Logs carry ids, sizes, routes, status codes and error
  kinds only (rule 7).

The server has no admin decrypt endpoint, no "lawful access" path, and no build or environment
flag that changes any of the above (rules 1–3).

---

## 14. Open questions

These are undecided. Step 0.4 reviews them and the user decides. Until then the implementation
MUST NOT pick an answer silently.

- **OQ-1 SQLCipher crypto backend on Windows.** SQLCipher needs a crypto provider (OpenSSL,
  LibTomCrypt, ...). PLAN §1 rules out building OpenSSL on Windows. Which backend do we ship,
  and does it count as a new crypto dependency under rule 4?
- **OQ-2 Audit evidence.** Confirm with links which audit covers which crate in §1.2
  (`openmls`, the RustCrypto crates, `ed25519-dalek`/`curve25519-dalek`, SQLCipher, `keyring`).
  Planned for step 5.2.
- **OQ-3 Identity key on linked devices.** Does only the first device hold `IK`, so that only
  it can link and revoke devices and losing it means a key change, or does the link response
  carry `IK` HPKE-sealed to the new device? Sealing it is not escrow (it never leaves the
  user's devices unencrypted), but it does widen the exposure if a device is stolen.
- **OQ-4 Handshake wire format.** If commits are `PublicMessage`, the server can check that
  `added_device_ids` and `removed_device_ids` match the commit, and can reject commits from
  non-members. The cost is that it sees proposal contents (it already knows membership). If
  they are `PrivateMessage`, the server trusts the routing the client declares. A lying member
  can then only cause wasted delivery or denial of service. Which one do we pick?
- **OQ-5 Local development transport.** Does the dev server (`cargo run -p vault-server`) run
  TLS with a local certificate, or may the client accept `http://` for loopback addresses
  only? Rule 3 forbids any flag that weakens crypto, so this has to be decided explicitly.
- **OQ-6 Usernames.** Final character set, whether a username can change, and whether it can
  ever be reused.
- **OQ-7 Device names.** How do device labels reach the user's other devices (for the device
  list screen) without the server seeing them? For example, as an encrypted message inside a
  personal MLS group, or only on the linking pair.
- **OQ-8 Account recovery.** When all devices are lost, can the username be registered again
  (which would look like a key change to contacts), or is it gone for good? PLAN has no
  recovery flow. Encrypted backups are v2.
- **OQ-9 Last-resort KeyPackage.** Should each device keep one reusable last-resort KeyPackage
  (RFC 9420 `last_resort` extension) so it can still be added when its supply runs out? The
  trade-off is reuse against availability.
- **OQ-10 Update cadence.** `MLS_UPDATE_INTERVAL`: how often, or after how many messages, a
  device sends a self-update commit for post-compromise security.
- **OQ-11 Group permissions.** Can any member add or remove members, or only the creator or
  admins? PLAN doesn't say. MLS itself lets any member commit.
- **OQ-12 Leaving a group.** A member can't commit its own removal in MLS. It has to send a
  Remove proposal that someone else commits. Is "leave group" in v1?
- **OQ-13 QR direction on desktop.** Desktops may not have a camera. Does N scan E's QR, does
  the user paste the `vaultlink:` text, or both? The QR carries an ephemeral link secret that
  passes through the UI (see THREAT_MODEL "Open questions").
- **OQ-14 Contact device changes.** Should a contact adding a new device show a notice, even
  though their identity key and safety number stay the same?
- **OQ-15 Accepting a changed key.** After a key-change warning, how does the user accept the
  new key so leaves under it are processed again? It needs a contract command (e.g.
  `acceptKeyChange`) that doesn't exist yet. Must the user acknowledge before sending?
- **OQ-16 Delivery-receipt aggregation.** In groups, is a message "delivered" or "read" when
  any member's device reports it, or when every member does? Are receipts per member shown in
  the UI?
