# Vault Chat protocol, v1

Status: draft. Step 0.4 (DeepSeek review) reviewed it, and step 0.5 folded in the accepted
findings. Finding ids from that review (G-xx, A-xx, M-xx, C-xx, P-x) are cited in brackets where
they changed the text.
`docs/PLAN.md` §1–3 and `AGENTS.md` are the source of truth. Wherever this document says
**proposed**, the value or mechanism is a starting point that the implementing step (1.1 or
2.1) confirms. Anything undecided is listed under [Open questions](#14-open-questions), not
settled here. Items marked **USER DECISION REQUIRED** must not be resolved by an agent.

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
| Application messages | Always `PrivateMessage` (RFC 9420 §6: "Applications MUST use PrivateMessage to encrypt application messages") |
| Handshake messages | Commits are sent by value. v1 never sends standalone proposals: every proposal is carried inside the commit that applies it, and a client drops any standalone proposal it receives [G-13]. The commit wire format is [OQ-4](#14-open-questions) (USER DECISION REQUIRED). Until it is decided, implementations use `PrivateMessage`, the RFC's SHOULD |
| Ratchet tree | Carried in the Welcome with the `ratchet_tree` extension (RFC 9420 §12.4.3.3). The server never stores the tree |
| External senders | None. Groups are created with no `external_senders` extension (RFC 9420 §12.1.8.1). Clients MUST reject external proposals, external commits (RFC 9420 §12.4.3.2) and any message whose sender type is not `member` [G-05] |
| `authenticated_data` | MUST be empty in every MLS message. It travels in the clear in `PrivateMessage`. Receivers reject a message with non-empty `authenticated_data` as `invalid_ciphertext` [G-17] |
| Padding | The padded `PrivateMessageContent` plaintext (content plus zero padding, RFC 9420 §6.3.1) is a multiple of `MLS_PADDING_BLOCK` bytes, so every message is at least one block. Configured through OpenMLS's padding size [G-17] |
| Out-of-order tolerance | `MLS_OUT_OF_ORDER_TOLERANCE`, `MLS_MAX_FORWARD_DISTANCE` (OpenMLS sender-ratchet config) |
| Past epochs kept for decryption | `MLS_MAX_PAST_EPOCHS`. Because the server accepts content only for the current epoch and queues in order (§6.4, §7), a device normally never needs a past epoch. The small value keeps the forward-secrecy window short |

All MLS crypto (HPKE, AEAD, KDF, signatures) goes through the `openmls_rust_crypto` provider.
The device-link channel (§9) also uses the provider's HPKE, HKDF and Ed25519, so it adds no new
crypto crate.

### 1.2 Primitives outside MLS (AGENTS.md rule 4)

These are the only crypto crates the client and server may use directly. Adding any other one
needs Opus plus a DeepSeek Pro review.

| Use | Crate | Notes |
| --- | --- | --- |
| MLS protocol (client) and KeyPackage / message-framing parsing (server) | `openmls`, `openmls_rust_crypto` | On the server, MLS parsing lives in one module that does only TLS deserialization, KeyPackage leaf-signature checks (§5.1) and message-header checks (§6.4). It never creates, joins or processes a group [G-14] |
| Local database encryption | **USER DECISION REQUIRED ([OQ-1](#14-open-questions))**. Draft: SQLCipher via `rusqlite` | Whole-file encryption of the client store. SQLCipher needs a C crypto backend (vendored OpenSSL on Windows), which conflicts with PLAN §1 and rule 4 [P-1] |
| Local database key storage | `keyring` | Holds the 256-bit DB key in the OS keychain (Windows Credential Manager). Not a crypto primitive, but it guards one |
| Random bytes (DB key, ids, nonces, tokens) | `getrandom` (OS CSPRNG) | Already in the tree through `openmls_rust_crypto` |
| Safety-number hash | `sha2` (RustCrypto SHA-512) | Already in the tree through `openmls_rust_crypto` |
| Signatures outside MLS (device list, auth challenge, registration proof) | Ed25519 through the `openmls_rust_crypto` provider's sign/verify. On the server, `ed25519-dalek`, the same implementation the provider uses | No new implementation |
| Session-token hashing on the server | `sha2` (SHA-256) | |
| Wiping secrets in memory | `zeroize` | Not a primitive. Used on the DB key and on link secrets |

Step 5.2 records the audit status of each crate above, with links. Each crate is also reviewed
before the phase that first introduces it, not only at 5.2 [A-14]. The list of who audited
what is not settled yet: see [OQ-2](#14-open-questions).

### 1.3 Keys a device holds

| Key | Type | Created | Leaves the device? |
| --- | --- | --- | --- |
| Identity key `IK` | Ed25519 | At sign-up, on the first device | Never unencrypted. Whether a linked device gets an encrypted copy is [OQ-3](#14-open-questions) |
| Device signature key `DSK` | Ed25519 | Per device | Never. This is the MLS leaf signature key |
| KeyPackage HPKE init keys | X25519 | Per KeyPackage | Never. Private halves live in the local store until used, then are deleted (§6.6) |
| MLS group secrets | per epoch | OpenMLS | Never |
| Local DB key | 256 random bits | First launch | Never. Kept only in the OS keychain |
| Session token | 256 random bits | Server, per session | Sent only to the server it came from, in a header |

### 1.4 MLS state persistence [G-06]

All OpenMLS provider state MUST be stored in the encrypted local store, never in plain files
or only in memory: group state, the ratchet tree, message secrets and sender-ratchet
generations, past-epoch secrets kept under `MLS_MAX_PAST_EPOCHS`, the proposal store, any
pending commit, and KeyPackage private keys. A state change and the local effect it produces
(stored message, ack bookkeeping) are written in one store transaction, so a crash can't leave
a used ratchet key behind or lose a processed message.

Required tests (1.1): encrypt, restart the client, decrypt; replaying a ciphertext after a
restart is rejected; a pending commit survives a restart and is merged or cleared as §6.4
says.

---

## 2. Transport and encoding

- **TLS:** HTTPS and WSS only, TLS 1.3, `rustls` on both sides. The client talks only to the
  one server URL the user configured (AGENTS.md rule 6). The client rejects any server URL
  whose scheme isn't `https` (`setServerConfig` fails with `INVALID_INPUT{field: "url"}`).
  How a developer runs a local server with TLS is [OQ-5](#14-open-questions) (USER DECISION
  REQUIRED). No option may add a runtime path that accepts `http://` [P-2].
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

### 2.1 Routes [A-03, C-13]

The full v1 route table. The server serves exactly these routes and nothing else (the rule 3
test in THREAT_MODEL §6 compares against this table). **Auth** `token` means
`Authorization: Bearer` (§4.1) is required, otherwise `401 UNAUTHENTICATED`.

| Route | Auth | Section |
| --- | --- | --- |
| `GET /v1/meta` | none | §2.2 |
| `GET /v1/usernames/{username}/availability` | none | §3.1 |
| `POST /v1/accounts` | none | §4 |
| `POST /v1/auth/challenge` | none | §4.1 |
| `POST /v1/auth/session` | none | §4.1 |
| `POST /v1/devices/me/key-packages` | token | §5.1 |
| `GET /v1/devices/me/key-packages/count` | token | §5.1 |
| `POST /v1/users/{user_id}/key-packages/claim` | token | §5.2 |
| `POST /v1/groups` | token | §6.2 |
| `GET /v1/groups/{group_id}` | token | §6.7 |
| `POST /v1/groups/{group_id}/commits` | token | §6.4 |
| `POST /v1/groups/{group_id}/messages` | token | §6.5 |
| `POST /v1/groups/{group_id}/rejoin-requests` | token | §6.7 |
| `GET /v1/ws` | token in the first frame | §7 |
| `GET /v1/queue` | token | §7 |
| `POST /v1/queue/ack` | token | §7 |
| `GET /v1/users/by-username/{username}` | token | §8 |
| `GET /v1/users/{user_id}` | token | §8 |
| `PUT /v1/accounts/me/device-list` | token | §8 |
| `DELETE /v1/devices/{device_id}` | token | §9.3 |
| `POST /v1/link-sessions` | token | §9.1 |
| `GET /v1/link-sessions/{link_id}/request` | token | §9.1 |
| `POST /v1/link-sessions/{link_id}/response` | token | §9.1 |
| `DELETE /v1/link-sessions/{link_id}` | token | §9.1 |
| `POST /v1/link-sessions/request` | none (`link_id` in the body is the capability) | §9.1 |
| `POST /v1/link-sessions/response` | none (`link_id` in the body is the capability) | §9.1 |

Unauthenticated routes are rate-limited per IP address (kept in memory only).

### 2.2 Server metadata [C-13]

`GET /v1/meta` returns `200 {v, supported_versions: [1], limits: {max_commit_bytes,
max_welcome_bytes, max_application_message_bytes, max_group_devices, max_devices_per_user}}`.
The client calls it when the user sets the server URL and on each connect, and fails closed
with "update the app" if `1` is not in `supported_versions`.

---

## 3. Identity

### 3.1 Usernames

A unique handle the server stores in plaintext (PLAN §2). **Proposed:** `^[a-z0-9_]{3,32}$`,
compared after lowercasing (`USERNAME_MIN_LEN`, `USERNAME_MAX_LEN`). Rules on changing or
reusing usernames are [OQ-6](#14-open-questions).

`GET /v1/usernames/{username}/availability` returns `200 {v, status: "available" | "taken" |
"invalid"}` for the sign-up screen. It needs no account, so it is rate-limited per IP
(`RL_USERNAME_CHECK_PER_IP`). It reveals that a username exists, which sign-up reveals anyway
(THREAT_MODEL §2) [C-13, M-11].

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
- **Scope of leaf validation** [G-03, G-04]:
  - On a Welcome, the five steps run for **every** non-blank leaf in the ratchet tree, not only
    the joiner's own (RFC 9420 §12.4.3.1, "For each non-empty leaf node, validate the
    LeafNode").
  - No two leaves may carry the same `device_id` or the same signature key. A commit that Adds
    a `device_id` or signature key already in the tree is rejected, unless the same commit
    Removes that leaf first (the rejoin of §6.7).
  - A commit whose UpdatePath, or an Update, changes a leaf's credential identity bytes, or
    gives a `device_id` a signature key other than the one in its signed device list, is
    rejected as `invalid_credential`. Our successor policy (RFC 9420 §5.3.1) is: the identity
    bytes MUST NOT change.
- **Pinning happens only** when the client creates or joins a chat with a user, or shows their
  safety number. A plain lookup (`lookupUser`, §8) fetches and checks the device list but
  doesn't pin it [C-14].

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
   clock, and each KeyPackage (§5.1). The device list MUST have `version` 1, `user_id` and
   `identity_key` equal to the request's, and **exactly one** entry, whose `device_id` and
   `signature_key` equal the uploaded ones [G-18]. Failures map to `400 INVALID_SIGNATURE`
   (bad signature) or `400 MALFORMED{field}` (list contents don't match). Then it stores the
   account and replies `201 {v}`. The device then authenticates (§4.1).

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
`200 {v, stored, total}`. The server MUST parse each KeyPackage (it is public data; this is
hygiene against junk uploads, not a trust decision) and reject it with
`400 INVALID_KEY_PACKAGE{index}` unless [G-14]:

- the protocol version is MLS 1.0 and the suite is 0x0001;
- the credential is a `BasicCredential` whose identity (§3.3) names the uploading device;
- the leaf signature key is that device's `DSK`, and the KeyPackage and leaf signatures verify;
- the capabilities list suite 0x0001 and `BasicCredential`, and every extension the KeyPackage
  carries is one v1 knows (no unknown extension);
- the lifetime is valid now and no longer than `KEY_PACKAGE_LIFETIME` (plus clock skew);
- the init key isn't a duplicate of one already stored, in this batch or before.

Clients re-run the same checks plus §3.3 on every KeyPackage they claim. They never rely on the
server's check. Each device keeps at most `KEY_PACKAGE_MAX_STORED` KeyPackages on the server.

`GET /v1/devices/me/key-packages/count` returns `200 {v, count}`. A client tops up to
`KEY_PACKAGE_BATCH_SIZE` when the count drops below `KEY_PACKAGE_LOW_WATERMARK`. The server
deletes expired KeyPackages.

### 5.2 Claim (single use)

`POST /v1/users/{user_id}/key-packages/claim {v, device_ids?: [...]}` returns
`200 {v, key_packages: [{device_id, key_package_b64}]}`, with one KeyPackage for each device in
the target's current device list (or only for the listed `device_ids`, which the rejoin of §6.7
uses). The claimer works out which devices got none by comparing with the device list, so the
response doesn't list them [M-5]. The server **deletes** each returned KeyPackage in the same
transaction, so a KeyPackage is never handed out twice. If no requested device has one left,
it returns `409 NO_KEY_PACKAGES`. A device can claim its own user's KeyPackages, which is how
it adds its other devices.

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

enum { text(1), receipt(2), group_meta(3), leave_request(4), (65535) } ContentType;

struct {
  ContentType type;
  select (type) {
    case text:       opaque utf8<V>;                      // at most MAX_TEXT_BYTES
    case receipt:    ReceiptKind kind; opaque message_ids<V>;   // ids of 16 bytes each
    case group_meta: opaque title<V>;                     // at most MAX_GROUP_TITLE_BYTES
                     opaque replaces_group_id<V>;         // empty, or 16 bytes (§6.7)
    case leave_request: struct {};                        // §6.3, no fields
  };
} ContentBody;

enum { delivered(1), read(2), (255) } ReceiptKind;
```

- The sender's identity comes from the authenticated MLS sender leaf, never from the content.
- `group_meta` is last-writer-wins by `(epoch, sent_at_ms, message_id)` and idempotent. After
  every commit that Adds leaves, the committer sends the current `group_meta` in the new epoch,
  because a new member can't read the one sent at epoch 1 [G-10].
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

The group is created with an empty `external_senders` list and no `external_pub` in its
GroupInfo, so nobody outside it can join by external commit (§1.1) [G-05].

### 6.3 Add, remove, update

| Operation | MLS action | Routing change sent with the commit |
| --- | --- | --- |
| Add a user | Claim and validate KeyPackages, Add for each device, commit plus Welcome | `added_device_ids` |
| Remove a user | Remove every leaf of that user, commit | `removed_device_ids` |
| Add your own newly linked device | Add, commit plus Welcome (§9) | `added_device_ids` |
| Remove your own revoked device | Remove that leaf, commit | `removed_device_ids` |
| Update (rotate keys) | Self-update commit (commit with an UpdatePath), which gives post-compromise security for the committer's own leaf | none |
| Honour a leave request | Remove every leaf of the requesting user, commit | `removed_device_ids` |
| Rejoin a stuck device (§6.7) | Remove its old leaf and Add a fresh KeyPackage for the same device in one commit, plus Welcome | `added_device_ids` and `removed_device_ids` both name it |

When a client gets a commit, it re-checks every added or updated leaf (§3.3). If one fails, it
doesn't merge the commit, marks the chat `broken` (§6.7), and raises a `decryption_failed`
event.

**Update cadence** [G-16, resolves OQ-10]. Post-compromise security is per member: a stolen
leaf key keeps working until **that device** replaces its own leaf (RFC 9420 §3.2, §16.6).
Another member's commit doesn't heal it. So each device sends a self-update commit in a group
when `MLS_UPDATE_INTERVAL` has passed since its last one **and** it sent or received content in
that group since; and also right after this account links or revokes a device. A device that
hasn't updated for `MLS_STALE_LEAF_AGE` is shown as stale on the group info screen (removing it
automatically is not in v1).

**Leaving** [G-13, C-6]. A member can't commit its own removal (RFC 9420 §12.2). To leave, the
device sends a `leave_request` application message and marks the chat `left` locally (read
only); so do the user's other devices when they receive it. Every device of **another** user
that receives it, after a random delay up to
`MEMBER_COMMIT_JITTER`, commits Remove for **every** leaf of the requesting user, so the user
leaves from all their devices. Late duplicates lose with `409 STALE_EPOCH` and are dropped
once the leaves are gone. A leave request is honoured whatever the group permission policy is.
Whether leaving is offered in v1 is [OQ-12](#14-open-questions); this is the mechanism if it is.
Who may add or remove *other* members is [OQ-11](#14-open-questions) (USER DECISION REQUIRED).

### 6.4 Commit ordering (epoch check)

`POST /v1/groups/{group_id}/commits`

```json
{ "v": 1, "submission_id": "<uuid>", "epoch": 4,
  "commit_b64": "...", "welcome_b64": "... or null",
  "added_device_ids": ["..."], "removed_device_ids": ["..."] }
```

- `epoch` is the epoch the commit was **built in**. The server holds `current_epoch` for each
  group and, in one serialized transaction:
  - if the group doesn't exist **or** the sender device isn't a member, returns
    `404 NOT_FOUND`, so a non-member can't learn whether a group exists [M-7];
  - **framing check** [G-08]: `commit_b64` MUST parse as an `MLSMessage` (version mls10)
    whose wire format is the one fixed for commits (OQ-4), whose cleartext header `group_id`
    equals the path's `group_id`, whose `epoch` equals the body's `epoch`, and whose
    `content_type` is `commit`; `welcome_b64`, if present, MUST parse as an `MLSMessage`
    with wire format `mls_welcome` and suite 0x0001. Otherwise `400 MALFORMED{field}`. This
    reads only the cleartext framing, never decrypts, and runs in the module of §1.2;
  - if `epoch != current_epoch`, returns `409 STALE_EPOCH {v, current_epoch}` and stores
    nothing;
  - if `added_device_ids` would take the group over `MAX_GROUP_DEVICES`, returns
    `413 PAYLOAD_TOO_LARGE{limit}`;
  - otherwise sets `current_epoch += 1`, queues `commit_b64` for every member device except
    the sender (removed devices included, so they learn they were removed), queues
    `welcome_b64` for each added device, applies the routing change, and returns
    `200 {v, epoch: current_epoch}`. All queue rows are written in the same transaction, so a
    200 means every row is durable [A-06].
- The sender merges its pending commit **only** after a 200. After a 409 it clears the pending
  commit, fetches and processes its queue until it reaches `current_epoch`, rebuilds the
  commit, and retries. It gives up after `COMMIT_MAX_RETRIES` and shows a `STALE_EPOCH` error.
- `submission_id` makes retries idempotent. If the server sees the same id again within
  `SUBMISSION_ID_TTL`, it returns the first result.
- The server can't check that the routing change matches the commit, because it can't read
  MLS. A member can therefore misdeclare `removed_device_ids` and cut a device off from
  delivery while it stays in the tree [A-09], or submit a well-framed commit that nobody can
  process and wedge the group [G-08]. §6.7 gives the detection and repair path. Making the
  server check commit contents needs `PublicMessage` commits: see
  [OQ-4](#14-open-questions) (USER DECISION REQUIRED).

### 6.5 Application messages

`POST /v1/groups/{group_id}/messages {v, submission_id, epoch, message_b64}` returns
`202 {v, accepted_at_ms}`. The rules are the same as for commits: a missing group or non-member
sender gets `404 NOT_FOUND`; `message_b64` MUST frame-check as a `PrivateMessage` with the
path's `group_id`, the body's `epoch` and `content_type` `application`, or `400 MALFORMED`;
and `epoch` must equal `current_epoch` or the server returns `409 STALE_EPOCH`. In that case
the client catches up, encrypts again in the new epoch, and resends. Only the current epoch is
accepted, not the previous one: once a Remove commit is accepted, nothing new is encrypted
under keys the removed member still holds, and every device's queue stays in epoch order
(§7). The server queues the message for every member device except the sender, in one
transaction; `202` means every row is durable [A-06]. The sender's other devices get it as
members of the group.

### 6.6 Joining from a Welcome [G-01, G-02]

A device that gets a `welcome` queue entry MUST check, in order, and drop the Welcome on any
failure (rule 9). The checks follow RFC 9420 §12.4.3.1 and §10.1:

1. It decrypts `encrypted_group_secrets` with the init key of a KeyPackage it still holds. A
   Welcome for a KeyPackage whose private key is already deleted fails here.
2. The suite in the Welcome, the GroupInfo and the KeyPackage is 0x0001 and the version is
   mls10.
3. The GroupInfo signature verifies against the signer's leaf, which is not blank.
4. The `ratchet_tree` extension is present, and its tree hash equals the GroupInfo's
   `tree_hash`. Every non-blank parent node is parent-hash valid.
5. Every non-blank leaf passes §3.3, with no duplicate `device_id` or signature key (§3.3).
6. The confirmation tag verifies against the GroupInfo's `confirmed_transcript_hash`.
7. The group has no `external_senders` extension (§1.1).
8. The `group_id` isn't a group this device already participates in (RFC 9420 §12.4.3: "New
   members MUST verify that group_id is unique"). The one exception is a group this device has
   marked `broken` and asked to rejoin (§6.7); it then discards the old group state first.
9. The `group_id` used from then on is the one inside the GroupInfo. The queue entry's
   `group_id` is routing metadata only; if the two differ, the Welcome is dropped.

Then the device deletes that KeyPackage's private key, in the same store transaction that saves
the new group state (§1.4). It deletes the key after a failed join too, if step 1 succeeded,
so the same KeyPackage can't be used twice. Required negative tests (1.1): a second Welcome to
the same KeyPackage, a tampered tree, a foreign leaf with a bad device list, a duplicate
leaf, a Welcome for a group already joined, and a queue `group_id` mismatch are each rejected.

### 6.7 Divergence, rejoin and recreate [G-08, G-09, A-05, A-09, C-3]

`GET /v1/groups/{group_id}` (member only, else `404`) returns
`200 {v, current_epoch, device_ids: [...]}`. Members already know the membership from the
tree, so this tells them nothing new.

A device marks a chat **broken** when it can't process a commit for its current epoch (failed
validation, failed decryption, or a commit rejected after a key change, §10.3), when its queue
overflowed (§7), or when `current_epoch` is ahead of its own epoch with nothing left in its
queue for that group. It also compares `device_ids` with the tree after each commit and every
`DEVICE_LIST_REFRESH`. A mismatch, or `404` from a group it holds, means it or someone else was
cut off. The chat is marked broken and the user is told.

A broken chat can't send. It is repaired in one of two ways, started by `resyncChat`:

- **Rejoin** (one device is stuck, the group is healthy). The device calls
  `POST /v1/groups/{group_id}/rejoin-requests {v}` (member only, rate-limited by
  `RL_REJOIN_PER_DEVICE`). The server queues an entry of kind `rejoin_request` carrying the
  requester's `device_id` to every other member device. Any healthy member device that gets it
  waits a random delay up to `MEMBER_COMMIT_JITTER`, checks that the device is still in the
  tree and its user's device list, claims one KeyPackage for that device (§5.2 `device_ids`),
  validates it, and commits Remove(old leaf) + Add(new KeyPackage) with a Welcome. Late
  duplicates lose with `409` and are dropped once the leaf has been replaced. A member answers
  at most one rejoin request per device per `REJOIN_MIN_INTERVAL`. The stuck device accepts the
  Welcome (§6.6 step 8) and keeps its decrypted history, read only. Messages sent while it was
  stuck are lost to it, and the chat shows a "some messages may be missing" notice.
- **Recreate** (the whole group is wedged, or nobody answered within `REJOIN_TIMEOUT`). The
  device creates a new group (§6.2) with the same member users, and its first `group_meta`
  carries `replaces_group_id` = the old group. A receiver shows it in place of the old chat
  only if it was a member of the old group and the creator's leaf was in the old group's tree;
  otherwise it is a new chat. The old group is abandoned. Recreate needs the user to confirm,
  because it re-adds every member, including whoever wedged the group (with `PrivateMessage`
  commits nobody can tell who that was; see OQ-4).

---

## 7. Delivery: per-device queues

- Each device has one queue. An entry is
  `{queue_id, group_id, kind, message_b64, received_at_ms}` (kinds below). Entries carry no
  sender id; recipients learn the sender from MLS. The server itself still knows which device
  submitted each entry (THREAT_MODEL §2).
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
  If processing can't continue, the entry is recorded as failed and acked, and the chat is
  marked broken (§6.7). Because the server accepts content only at `current_epoch` (§6.4,
  §6.5), every queue is in epoch order, so an offline device catches up from its queue without
  needing past-epoch secrets, however long it was away within `QUEUE_RETENTION`.
- **Replay** [G-07]: a device processes each `queue_id` at most once and records the highest
  processed `queue_id` in its store (§1.4). An entry at or below it is acked and dropped
  silently. A ciphertext OpenMLS rejects as already seen (a replayed generation) is dropped as
  `invalid_ciphertext` without a user-visible system message.
- **Overflow** [A-05]: a full queue never fails the sender. When a device's queue holds
  `MAX_QUEUE_ENTRIES_PER_DEVICE` entries, the server stops adding entries for that device only,
  records it as overflowed, and puts one final entry of kind `overflow` (no body) in its queue.
  The server never drops the oldest entries, so what is queued stays processable. A device that
  reaches an `overflow` entry marks every group with a newer epoch on the server
  (`GET /v1/groups/{group_id}`) broken and rejoins them (§6.7). The overflow flag clears once
  the device has drained its queue below half the limit.
- Entry kinds are `welcome`, `commit`, `application`, `rejoin_request` (carries `device_id`
  instead of `message_b64`, §6.7) and `overflow`. A client drops an entry kind it doesn't know.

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

The **existing device E** shows the link, and the **new device N** takes it in. How the link
gets from E to N (a QR code N can't scan without a camera, a copied `vaultlink:` text, or
both) is [OQ-13](#14-open-questions) (USER DECISION REQUIRED) [P-3, P-4]. Whatever is chosen,
the `vaultlink:` URI carries a link secret, so `contract.ts` is written for the option that
keeps it out of the WebView's JavaScript: Rust renders the QR and serves it to an `<img>` by an
opaque handle, Rust copies the URI to the OS clipboard on E, and Rust reads it from the
clipboard on N, then clears it. The URI is never persisted.

1. E creates an ephemeral HPKE key pair (`kE`, suite 0x0001 HPKE) and a 16-byte `link_secret`.
   It calls `POST /v1/link-sessions {v}`, which returns `201 {v, link_id, expires_at_ms}`
   (`LINK_SESSION_TTL`).
2. E offers `vaultlink:1?s=<server_origin>&l=<link_id>&k=<kE_pub_b64>&x=<link_secret_b64>`.
   N MUST reject a link whose `s` differs from the server it is configured for, so a link can't
   redirect it to another server (rule 6).
3. N generates its own `DSK`, `device_id` and KeyPackages. It builds
   `LinkRequest{label = "VaultChat v1 LinkRequest", link_id, kE_pub, link_secret, device_id,
   signature_key, device_label, kN_pub, key_packages<V>}`, signs it with its new `DSK`
   (proof of possession) [G-15], and HPKE-seals `{LinkRequest, signature}` to `kE_pub`, with
   `info = "VaultChat v1 Link" || link_id`. `kN` is N's own ephemeral HPKE key. N posts it to
   `POST /v1/link-sessions/request {v, link_id, request_b64}` (no auth; the `link_id` works as a
   capability and goes in the body, not the URL, so it doesn't reach access logs [M-9]). The
   server keeps only the **first** request for a `link_id`; any later one gets
   `410 LINK_EXPIRED` [G-15].
4. E fetches it (`GET /v1/link-sessions/{link_id}/request`, authenticated as E, returns
   `200 {v, request_b64 | null}`), opens it, and checks `link_secret`, `link_id`, `kE_pub`, the
   signature against `signature_key`, and every KeyPackage (§5.1 checks, credential naming
   N's `device_id`). If any check fails, E aborts and deletes the session.
5. Both devices compute
   `code = HKDF-SHA256(ikm = link_secret, info = "VaultChat v1 LinkCode" || kE_pub || kN_pub
   || signature_key)` and show it as `LINK_CODE_DIGITS` decimal digits. The user compares the
   two codes on screen. If they don't match, or the user cancels, the session is deleted.
6. Once the user confirms on E, E:
   - adds N to the device list (`version + 1`), signs it with `IK`, and uploads it (§8);
   - builds `LinkResponse{label = "VaultChat v1 LinkResponse", link_id, kN_pub, user_id,
     username, identity_key, signed_device_list, e_device_id}` (the full `SignedDeviceList`
     that now includes N), signs it with E's `DSK` [G-15], HPKE-seals `{LinkResponse,
     signature}` to `kN_pub`, and posts it to `POST /v1/link-sessions/{link_id}/response`.
     Whether the response also carries `IK` sealed to N is [OQ-3](#14-open-questions) (USER
     DECISION REQUIRED);
   - uses the KeyPackages from step 3 to commit Add(N) to every group E belongs to (§6.3).
     E does not upload N's KeyPackages; N uploads its own after it authenticates. Each group is
     a separate commit and can fail on its own. E retries failed groups in the background and
     reports them in `DeviceLinkStatusDto.pendingChatIds` until they succeed [A-15];
   - sends a self-update in each group afterwards (§6.3).
7. N polls `POST /v1/link-sessions/response {v, link_id}` (no auth), which returns
   `200 {v, response_b64 | null}`. It opens the response and checks `link_id`, `kN_pub`, the
   device-list signature against `identity_key`, that the list contains both N's entry and
   `e_device_id`, and E's signature against E's `signature_key` in that list. Then it pins
   `identity_key`, authenticates (§4.1), uploads a full KeyPackage batch, and processes the
   Welcomes in its queue.

E can cancel with `DELETE /v1/link-sessions/{link_id}`. The server only ever holds sealed blobs
for the link session and deletes the session when it completes, is cancelled or expires. **N
gets no message history.** MLS gives it the keys only from the epoch it joins. Contacts'
clients see the new leaf through §3.3 validation. A new device of a contact does not count as
an identity-key change ([OQ-14](#14-open-questions)).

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

The digits follow Signal's numeric fingerprint construction (libsignal
`NumericFingerprintGenerator`), with `SAFETY_NUMBER_VERSION` in libsignal's version field and
our `user_id` as the stable identifier [A-10]:

```
fp(user):
    h = uint16_be(SAFETY_NUMBER_VERSION) || identity_key(32) || user_id(16)   // not hashed yet
    repeat SAFETY_NUMBER_ITERATIONS times:
        h = SHA-512( h || identity_key )
    return h
digits(fp) = for each of the first 6 five-byte chunks of fp (30 bytes):
                 uint40_be(chunk) mod 100000, zero-padded to 5 digits
```

- The safety number for users A and B is the two 30-digit strings `digits(fp(A))` and
  `digits(fp(B))` concatenated with the lexicographically smaller string first (as Signal
  orders them), so both sides see the same 60 digits. It is shown as 12 groups of 5 digits.
- Step 1.1 MUST check this against libsignal's source and its published test vectors, and
  then record either "identical to libsignal for these inputs" or the exact differences. Until
  then, documents call it "Signal-style", not "Signal's".
- The QR payload is our own format, not Signal's protobuf:
  `uint16_be(SAFETY_NUMBER_VERSION) || fp(first)[0..32] || fp(second)[0..32]`, in the same order
  as the digits. It holds only hashes of public keys.
- Proposed values: `SAFETY_NUMBER_VERSION = 1` (the label of this construction) and
  `SAFETY_NUMBER_ITERATIONS = 5200` (Signal's value).
- The number covers the **identity keys** only, not individual devices. Device keys are
  covered because the identity key signs the device list (§3.3).

### 10.2 Verified state

The verified state is stored only in the local encrypted store, keyed by `(user_id,
identity_key)`. The server never learns it. To mark a contact verified, the UI sends back the
number it displayed. The core marks the contact verified only if that number is still current
(see `markVerified` in `contract.ts`). This is a freshness guard against a key that changed
while the screen was open. It is not a security control: the UI could send any digits it
reads from the DTO. The security comes from the user comparing the number with the contact
out of band [A-11].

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
question (OQ-8).

**Accepting a changed key** [C-1, resolves OQ-15]:

- While a contact is `key_changed`, `getSafetyNumber` shows the number for the **new** key,
  and `sendMessage` to every chat with that contact rejects with `KEY_CHANGED`. Nothing is sent
  to a chat whose membership includes an unaccepted key.
- `acceptKeyChange({userId, digits})` pins the new key only if `digits` is the current number
  for the new key (the same freshness guard as `markVerified`). The state becomes
  `unverified`, never `verified`. A `key_change_accepted` system message is added to every chat
  with that user.
- Commits rejected while the key was unaccepted left those chats broken. After accepting, the
  core runs the rejoin of §6.7 for each of them.
- Required tests (1.1): no send while `key_changed`; accept with stale digits fails; accept
  sets `unverified`; a later change of the accepted key raises `key_changed` again.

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
| 403 | `FORBIDDEN` | Any other authorization failure, e.g. revoking another user's device | | Report |
| 404 | `USER_NOT_FOUND` | Username or user id is unknown | | Show "no such user" |
| 404 | `NOT_FOUND` | Group, link session or queue entry not found, **or** the caller isn't a member or owner. The two cases are indistinguishable [M-7] | | For a group the client holds: mark the chat broken (§6.7) |
| 409 | `USERNAME_TAKEN` | Sign-up with a username already in use | | Ask for another |
| 409 | `ID_CONFLICT` | `user_id` or `device_id` is already in use | | Generate new ids and retry |
| 409 | `GROUP_EXISTS` | `group_id` is already in use | | Generate a new id and retry |
| 409 | `STALE_EPOCH` | Commit or message built for an epoch other than `current_epoch` | `current_epoch` | Fetch, merge, retry (§6.4) |
| 409 | `NO_KEY_PACKAGES` | No device of the target has a KeyPackage left | | Tell the user, try later |
| 409 | `DEVICE_LIST_CONFLICT` | Device list `version` isn't stored + 1, or the identity key changed | `current_version` | Refetch and re-sign |
| 410 | `LINK_EXPIRED` | Link session expired, completed, cancelled, or already has a request | | Start again |
| 413 | `PAYLOAD_TOO_LARGE` | Over a size limit (§12) | `limit` | Drop it and tell the user |
| 429 | `RATE_LIMITED` | Over a rate limit (§12) | `retry_after_ms`, plus a `Retry-After` header | Back off |
| 500 | `INTERNAL` | Server fault (the body never has details) | | Retry with backoff |
| 503 | `UNAVAILABLE` | Shutting down or overloaded | | Retry with backoff |

The UI never shows the server's `message`. It shows a fixed local string for each contract
error code; `message` goes only to local logs, after the same rule 7 filtering [A-07].

### 11.1 Server code → contract error [C-8]

How `crates/core` maps a server error to the `VaultError` the UI gets (`contract.ts`). A
"retry" entry means the core retries first and only surfaces the error when retries run out.

| Server code | Contract `VaultError.code` |
| --- | --- |
| `MALFORMED`, `INVALID_KEY_PACKAGE`, `FORBIDDEN`, `INTERNAL` (after retries) | `INTERNAL` (a bug or server fault; logged by code) |
| `UNSUPPORTED_VERSION` | `UNSUPPORTED_SERVER_VERSION` |
| `INVALID_USERNAME` | `USERNAME_INVALID` |
| `INVALID_SIGNATURE` | `VERIFICATION_FAILED` |
| `UNAUTHENTICATED`, `TOKEN_EXPIRED`, `CHALLENGE_FAILED` (after one re-auth) | `AUTH_FAILED` |
| `DEVICE_REVOKED` | `DEVICE_REVOKED`, plus the `session_invalidated` event |
| `USER_NOT_FOUND` | `USER_NOT_FOUND` |
| `NOT_FOUND` on a group | `CHAT_BROKEN` |
| `NOT_FOUND` on a link session, `LINK_EXPIRED` | `LINK_EXPIRED` |
| `USERNAME_TAKEN` | `USERNAME_TAKEN` |
| `ID_CONFLICT`, `GROUP_EXISTS` | none: the core makes new ids and retries |
| `STALE_EPOCH` (after `COMMIT_MAX_RETRIES`) | `STALE_EPOCH` |
| `NO_KEY_PACKAGES` | `NO_KEY_PACKAGES` |
| `DEVICE_LIST_CONFLICT` (after refetch and retry) | `INTERNAL` |
| `PAYLOAD_TOO_LARGE` | `PAYLOAD_TOO_LARGE` |
| `RATE_LIMITED` | `RATE_LIMITED` |
| `UNAVAILABLE` (after retries) | `UNAVAILABLE` |
| No TLS connection, DNS failure, timeout | `SERVER_UNREACHABLE` |

---

## 12. Limits (named parameters)

These names go in `crates/proto` as constants (or into server config where marked). The values
are **proposed defaults** that step 2.1 confirms. `QUEUE_RETENTION` is fixed by PLAN §3.

| Parameter | Proposed | Meaning |
| --- | --- | --- |
| `PROTO_VERSION` | 1 | Wire version |
| `MAX_REQUEST_BYTES` | 1 MiB | Any HTTP body, after base64 and JSON overhead |
| `MAX_APPLICATION_MESSAGE_BYTES` | 64 KiB | One application message (decoded bytes) |
| `MAX_COMMIT_BYTES` | 128 KiB | One commit (decoded bytes) [G-11] |
| `MAX_WELCOME_BYTES` | 384 KiB | One Welcome (decoded bytes). It carries the whole ratchet tree plus one encrypted secret per new member [G-11] |
| `MAX_TEXT_BYTES` | 16 KiB | UTF-8 text in `AppContent` (checked by the client) |
| `MAX_GROUP_TITLE_BYTES` | 256 | `group_meta` title (checked by the client) |
| `MAX_DEVICE_LABEL_BYTES` | 64 | Local device label (checked by the client) |
| `MLS_PADDING_BLOCK` | 256 B | `PrivateMessageContent` padding (§1.1) |
| `MLS_OUT_OF_ORDER_TOLERANCE` | 5 | OpenMLS sender-ratchet setting |
| `MLS_MAX_FORWARD_DISTANCE` | 1000 | OpenMLS sender-ratchet setting |
| `MLS_MAX_PAST_EPOCHS` | 3 | Old epochs kept for late messages (§1.1, §7: queues are in epoch order, so this is a safety margin, not a delivery window) [G-12] |
| `MLS_UPDATE_INTERVAL` | 7 days | Self-update cadence (§6.3) [G-16] |
| `MLS_STALE_LEAF_AGE` | 30 days | A leaf not updated for this long is shown as stale (§6.3) |
| `MEMBER_COMMIT_JITTER` | 0–30 s | Random delay before committing a leave or rejoin for someone else (§6.3, §6.7) |
| `REJOIN_MIN_INTERVAL` | 10 min | A member answers one rejoin request per device in this window (§6.7) |
| `REJOIN_TIMEOUT` | 24 h | After this with no Welcome, the UI offers Recreate (§6.7) |
| `MAX_GROUP_DEVICES` | 200 | Leaves in one group (server config). **USER DECISION REQUIRED** with `MAX_DEVICES_PER_USER`: together they cap a group at 40 users [A-04, P-8] |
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
| `MAX_QUEUE_ENTRIES_PER_DEVICE` | 10 000 | At this size the server stops queuing for that device and adds an `overflow` entry (§7). Senders are never refused because of it |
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
| `RL_LINK_UNAUTH_PER_IP` | 30 / hour | §9.1, the two unauthenticated link routes |
| `RL_USERNAME_CHECK_PER_IP` | 30 / hour | §3.1 |
| `RL_REJOIN_PER_DEVICE` | 10 / hour | §6.7 |

**Size check required in step 1.1** [G-11]: build a group at `MAX_GROUP_DEVICES` leaves in one
commit and measure the commit and the Welcome. The two `MAX_*_BYTES` above are estimates (a
full 200-leaf tree is on the order of 50–70 KiB, plus about 200 B of encrypted group secrets
per new member). If a measurement exceeds a limit, lower the batch size the client adds per
commit, and record the measured sizes here.

---

## 13. What the server stores

### 13.1 Stored

| Table (logical) | Columns |
| --- | --- |
| accounts | `user_id`, `username`, `identity_key`, `created_at_ms` |
| devices | `device_id`, `user_id`, `signature_key`, `created_at_ms`, `revoked`, `queue_overflowed` |
| device_lists | `user_id`, `version`, signed bytes, signature |
| key_packages | `id`, `device_id`, opaque KeyPackage bytes, `expires_at_ms`. Deleted when claimed |
| groups | `group_id`, `current_epoch`, `created_at_ms` |
| group_members | `group_id`, `device_id` (routing only) |
| queue | `queue_id`, `device_id`, `group_id`, `kind`, opaque MLS bytes (or the requester's `device_id` for `rejoin_request`), `received_at_ms` |
| submissions | `submission_id`, `device_id`, result, `expires_at_ms` |
| auth_challenges | `challenge_id`, `device_id`, `nonce`, `expires_at_ms` (single use) |
| sessions | `SHA-256(token)`, `device_id`, `expires_at_ms` |
| link_sessions | `link_id`, `user_id`, sealed request and response blobs, `expires_at_ms` |

This is the metadata THREAT_MODEL §2 lists: usernames, devices, group membership, which device
sent what, sizes and timing, presence and link events. The server also sees IP addresses in
memory, for rate limits and TLS. (PLAN §2's shorter list is a summary; THREAT_MODEL §2 is the
full statement.)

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

These are undecided unless marked resolved. Items marked **USER DECISION REQUIRED** are the
user's to decide; until then the implementation MUST NOT pick an answer silently, and MUST NOT
weaken any AGENTS.md promise while it waits. Step 0.4's recommendation is given for each.

- **OQ-1 Local store encryption. USER DECISION REQUIRED** [P-1]. SQLCipher needs a C crypto
  provider; on Windows that means vendored OpenSSL, which PLAN §1 rules out and which is a new
  crypto dependency under rule 4. Options:
  - **(a)** Plain SQLite plus per-record AEAD (AES-128-GCM or ChaCha20-Poly1305 from the
    RustCrypto crates already in the tree through `openmls_rust_crypto`), keyed from the DB
    key. Needs a written storage spec before 1.1: key derivation per table, nonce discipline
    (random 96-bit nonces or a counter that survives crashes), AAD = table name + primary key +
    schema version so records can't be swapped, negative tests (swapped, truncated, replayed
    rows), and a DeepSeek Pro review. It loses whole-file opacity: table shapes, row counts and
    sizes are visible on disk.
  - **(b)** Keep SQLCipher with vendored OpenSSL, as an explicit user relaxation of PLAN §1
    and a rule 4 exception, with Opus + DeepSeek Pro review.
  - Step 0.4 recommends **(a)**. If (a) is chosen, PLAN §3's "SQLCipher" line and step 1.1's
    "SQLCipher store" test need rewording (see the 0.5 report).
- **OQ-2 Audit evidence.** Confirm with links which audit covers which crate in §1.2
  (`openmls`, the RustCrypto crates, `ed25519-dalek`/`curve25519-dalek`, SQLCipher, `keyring`).
  Planned for step 5.2.
- **OQ-3 Identity key on linked devices. USER DECISION REQUIRED** [A-01]. Options:
  - **(a) First device only.** Only it can sign device lists, so only it can link and revoke.
    If it is lost or stolen, no other device can revoke it or link a replacement, and the
    account can only be rebuilt with a new `IK` (a key change for every contact, OQ-8).
  - **(b) `IK` sealed to each linked device.** `LinkResponse` also carries `IK`, HPKE-sealed to
    `kN_pub` inside the already-sealed response. Not escrow: `IK` never leaves the user's own
    devices unencrypted and is never uploaded in a recoverable form (rule 2). It widens
    exposure: stealing any one device gives `IK`, which lets the thief sign device lists until
    the user notices.
  - Step 0.4 recommends **(b)**, with the wider exposure stated in THREAT_MODEL §7. Separately,
    at group level any of the user's devices can already commit Remove of a sibling's leaf
    (§9.3 step 3) without `IK`, under either option.
- **OQ-4 Commit wire format. USER DECISION REQUIRED** [G-08]. Options:
  - **(a) `PrivateMessage` commits** (RFC 9420 §6 SHOULD; the current default). The server
    sees only the cleartext header (group, epoch, content type). It trusts the routing the
    client declares, so a lying member can cut off a device (A-09) or wedge the group with a
    commit nobody can process (G-08). §6.7 detects and repairs both, but repair costs a rejoin
    or a recreate, and nobody can tell who sent the bad commit.
  - **(b) `PublicMessage` commits** (allowed by RFC 9420 §6 "where it is necessary for the
    Delivery Service to examine such messages"). The server can parse the commit, check the
    sender is a member leaf, check `added_device_ids` / `removed_device_ids` against the
    proposals, and verify the signature against the sender's leaf, which blocks both attacks
    at the door. The cost: the server sees proposal contents and leaf keys (it already knows
    membership and device keys), and server-side MLS parsing grows (still no decryption). The
    UpdatePath stays HPKE-encrypted.
  - Step 0.4 recommends **(b)**.
- **OQ-5 Local development transport. USER DECISION REQUIRED** [P-2]. The client never
  accepts `http://` at runtime, in any build. Options for running a dev server:
  - **(a)** The dev server uses a certificate from a local development CA that the developer
    installs in the OS trust store (mkcert-style). The client code is identical in every build;
    nothing in the app changes how TLS is verified. Least weakening.
  - **(b)** Step 0.4's recommendation: a self-signed dev certificate pinned only in debug
    builds (`cfg(debug_assertions)`), and `ServerConfigDto` validation rejecting `http://`
    unconditionally. This is a build-dependent trust path, which rule 3 ("no ... `cfg`
    features that alter crypto, ... verification") arguably forbids, so it needs an explicit
    user ruling.
  - (c) `http://` for loopback only. Not recommended: a runtime path that skips TLS.
  - Whatever is chosen, 5.1 and 5.4 test that a release build refuses `http://` and an
    untrusted certificate.
- **OQ-6 Usernames.** Final character set, whether a username can change, and whether it can
  ever be reused.
- **OQ-7 Device names.** How do device labels reach the user's other devices (for the device
  list screen) without the server seeing them? For example, as an encrypted message inside a
  personal MLS group, or only on the linking pair.
- **OQ-8 Account recovery.** When all devices are lost, can the username be registered again
  (which would look like a key change to contacts), or is it gone for good? PLAN has no
  recovery flow. Encrypted backups are v2.
- **OQ-9 Last-resort KeyPackage.** Should each device keep one reusable "last resort"
  KeyPackage so it can still be added when its supply runs out? RFC 9420 §16.8 allows it ("An
  application MAY allow for reuse of a 'last resort' KeyPackage"). It defines no extension for
  it: the `last_resort` extension comes from the MLS extensions draft, and OpenMLS supports it.
  The trade-off is reuse against availability.
- **OQ-10 Update cadence.** *Resolved in 0.5* [G-16]: §6.3, `MLS_UPDATE_INTERVAL` = 7 days
  with activity, plus after every link or revoke.
- **OQ-11 Group permissions. USER DECISION REQUIRED.** Can any member add or remove members,
  or only the creator or admins? PLAN doesn't say. MLS itself lets any member commit. Until
  it's decided, the contract keeps `addMembers` / `removeMember` open to any member, and leave
  requests (§6.3) are honoured whatever the policy.
- **OQ-12 Leaving a group.** The mechanism is defined in §6.3 (`leave_request` application
  message, committed by another member) and the contract has `leaveGroup`. Whether v1's UI
  offers it is the user's call.
- **OQ-13 Getting the link to the new device. USER DECISION REQUIRED** [P-3, P-4, C-2].
  Desktop-to-desktop, N usually has no camera, so PLAN §3's "scans a QR code" doesn't work
  as written. Options:
  - **(a) Rust-only path** (what `contract.ts` models now). E: Rust renders the QR, the UI
    shows it through an opaque image URL, and a "Copy link" button makes Rust put the URI on
    the OS clipboard. N: a "Paste link" button makes Rust read the clipboard and then clear it.
    The secret never enters JavaScript on either side. Residual risk: clipboard managers,
    clipboard history and screenshots (THREAT_MODEL §7).
  - **(b) Paste box.** As (a), but N's UI has a text box the user pastes into, so the URI
    passes through the WebView. Needs explicit consent text, the box never persisted, cleared
    after use. A narrow exception to rule 5.
  - **(c) Camera scan on N.** Frames go through the WebView, and many desktops have no camera.
    Not recommended for v1.
  - Step 0.4 recommends Rust-rendered QR plus, on N, only the paste path that can't be avoided,
    with explicit consent. That is (a) or (b), depending on whether the user accepts the
    clipboard read in Rust. PLAN §3 needs rewording from "scans" (see the 0.5 report).
- **OQ-14 Contact device changes.** Should a contact adding a new device show a notice, even
  though their identity key and safety number stay the same?
- **OQ-15 Accepting a changed key.** *Resolved in 0.5* [C-1]: §10.3, `acceptKeyChange`.
  Sending is blocked until the user accepts.
- **OQ-16 Receipt semantics. USER DECISION REQUIRED** [P-5]. In groups, is a message
  "delivered" or "read" when any member's device reports it, or only when every member's
  does? Are per-member receipts shown? Receipts are sent per device in every option.
  Step 0.4 recommends: per-device receipts on the wire, and the UI shows the furthest status
  any other member has reached ("delivered" once any member's device has it, "read" once any
  member has read it). `OutgoingStatus` in `contract.ts` carries one aggregated status and
  works for either rule.
- **OQ-17 Group size. USER DECISION REQUIRED** [A-04, P-8]. `MAX_GROUP_DEVICES` = 200 with
  `MAX_DEVICES_PER_USER` = 5 caps a group at 40 users if everyone links every device. Options:
  keep both (40-user groups), raise `MAX_GROUP_DEVICES` (bigger Welcomes, see the §12 size
  check), or lower `MAX_DEVICES_PER_USER`. Step 0.4 asks only that the user confirm it.
