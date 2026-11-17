# Vault Chat threat model, v1

Status: draft for phase 0.2. Step 0.4 reviews it. `docs/PLAN.md` §2 and `AGENTS.md` are the
source of truth. `docs/PROTOCOL.md` holds the mechanisms; section numbers like "P§6.4" point
into it.

## 1. Promises

Enforced by the rules in `AGENTS.md` and tested in phase 5:

1. **Confidentiality.** Only the sender's and recipients' devices can read a message. The
   server, its operator, its database and the network can't.
2. **No backdoor.** No key escrow, no admin decrypt path, no plaintext or key logging, no
   telemetry.
3. **Forward secrecy.** A key stolen today doesn't decrypt yesterday's messages.
   **Post-compromise security.** After a commit that replaces the compromised leaf's keys, a
   stolen key stops working.
4. **Visible key changes.** A contact's identity-key change is always shown, and a verified
   state is never silently kept or reset.
5. **Fail closed.** A failed verification, decryption or epoch check gives an error and drops
   the message. The client never sends unencrypted.

## 2. What the server still learns (v1, stated honestly)

From PLAN §2, and made concrete by P§13.1:

- Account usernames, and each account's identity public key.
- Which devices exist (device ids and public signature keys) and when each was added or
  revoked.
- Who is in which group, at device level, since MLS routing needs it. It also learns when
  membership changes and how many commits a group has (its epoch).
- Message sizes (after `MLS_PADDING_BLOCK` padding) and timing: who sends to which group, when,
  and when each device fetches and acks.
- IP addresses, while connections are open. They are used in memory for rate limits and never
  stored (P§13.2).
- Who looks up which username and who claims whose KeyPackages.

Sealed sender and metadata hiding are v2 (PLAN §7).

## 3. Out of scope

- **A compromised endpoint**: malware, a keylogger or screen capture on the user's PC, or a
  malicious OS. Such an attacker can read whatever the user can read.
- **Users who never compare safety numbers while the server lies about keys.** A malicious
  server can hand out its own identity key for a contact on first contact (trust on first
  use). Comparing safety numbers detects this. Key transparency, which would catch it without
  that, is v2.
- Hiding metadata from the server (§2), denial of service by the server operator (it can drop
  or delay anything), traffic analysis by a global network observer.
- Encrypted files and attachments, backups, and mobile platforms (v2).
- Supply-chain compromise of pinned dependencies. Step 5.2 reduces this risk but doesn't
  remove it.

## 4. Assets

| Asset | Where it lives | Protection |
| --- | --- | --- |
| Message plaintext (text, receipts, group titles) | Sender's and recipients' devices, in the local store | MLS `PrivateMessage` on the wire. SQLCipher at rest |
| Identity private key `IK` | Device local store | Never leaves the device unencrypted (OQ-3). SQLCipher |
| Device signature keys `DSK`, HPKE init keys | Device local store | Never leave the device. SQLCipher |
| MLS epoch and group secrets | Device memory and local store | OpenMLS. Deleted as epochs advance (forward secrecy) |
| Local DB key | OS keychain (`keyring`) | Bound to the OS user account. Zeroized in memory on lock |
| Verified states and pinned identity keys | Local store | Never sent to the server |
| Session tokens | Device memory, server stores the hash | Short TTL, never logged, never in URLs |
| Link secret | QR code, both devices briefly | Single use, `LINK_SESSION_TTL`, zeroized |
| Social graph metadata | Server | **Not protected** in v1 (§2) |

## 5. Adversaries

| Adversary | Capabilities | Mitigation | What remains |
| --- | --- | --- | --- |
| **Network attacker** | Reads, changes, replays and drops traffic | TLS 1.3 (rustls) to the configured server only. MLS end-to-end encryption and authentication inside it. Signed auth challenge bound to the origin (P§4.1) | Timing and sizes visible to the TLS observer. Denial of service |
| **Server operator / compromised server** | Everything the server stores and sees (§2). Can serve false keys, device lists or KeyPackages, reorder or drop messages, lie about routing | Holds no plaintext or private keys (P§13). Device lists signed by `IK` and pinned on first use (P§3.3). Leaf validation fails closed. MLS detects tampering and replay. Safety numbers detect a swapped key. Key changes are warned about (P§10.3) | Trust-on-first-use man-in-the-middle on unverified contacts (§3). Learns all of §2. Can refuse service. Can drain KeyPackages (rate limits only slow other users down) |
| **Database thief** (gets the server DB file) | Offline copy of P§13.1 | Only public keys, ciphertext, routing and token **hashes**. Queue expires after 30 days | Same metadata as the operator, for the stolen time window |
| **Stolen device, app locked or powered off** | The disk image | SQLCipher store. DB key in the OS keychain, which is tied to the Windows account | If the Windows account itself is compromised, so is the store (endpoint, out of scope). The app-lock design is still open (§8) |
| **Stolen device, unlocked** | Live app | Revoke it from another device (P§9.3): its sessions end, its queue is deleted, and it is removed from every group by commit | Reads everything until it is revoked. History already on it stays readable |
| **Malicious group member** | Legitimate member with its own keys | MLS authenticates the sender from the leaf, so content can't name another sender. Receivers validate leaves (P§3.3). Epoch ordering (P§6.4) | Can read and leak the group's messages (inherent). Can spam. Can misdeclare routing (OQ-4). May be able to add or remove members (OQ-11) |
| **Removed member** | Kept the old group state and keys | The remove commit advances the epoch. New epoch secrets are unknown to the removed leaf. The server stops routing to it | Messages from before removal stay readable to it (inherent) |

## 6. How each no-backdoor rule is tested

Step 5.1 is DeepSeek Pro's audit, 5.2 the dependency review, 5.3 Opus's fixes plus regression
tests, and 5.4 Sol's independent backdoor hunt. Tests from earlier phases that phase 5 re-runs
and extends are listed too.

| AGENTS.md rule | How it is tested |
| --- | --- |
| **1. Server never sees plaintext** | 2.2 canary integration test: send `CANARY-7f3a…` and assert it isn't in the SQLite file, the server logs or captured responses. 5.4 repeats this against the running server and two apps, and greps the DB, logs and a network capture. 5.1 audits `crates/server` for any MLS-decrypt or content-parse code path |
| **2. No key escrow** | 5.1 audit: every outbound request type in `crates/proto` checked, so that no field carries private-key material (only public keys, KeyPackages, signatures, MLS ciphertext and HPKE-sealed link blobs). Test (5.3): serialize every request type built during the 2.2 flows and assert that none contains the bytes of any local private key. 5.4 greps the server DB for client private-key bytes exported from a test build's store |
| **3. No hidden code paths** | 5.1 source audit: no admin or debug routes, no env vars or `cfg` features that alter crypto, ciphersuite, verification or logging, no hard-coded member or device ids. Test (5.3): the server route table equals the list in PROTOCOL.md. Test: group membership after create, add and remove equals exactly the intended devices. 5.4 searches the source for decrypt or log paths |
| **4. No home-made crypto** | 5.2 dependency review: the crypto crates in `Cargo.lock` match PROTOCOL.md §1.2 exactly. `cargo-deny` config (5.3) bans the others. 5.1 audit for hand-rolled primitives (custom XOR, KDF, MAC or RNG code) |
| **5. Crypto stays in Rust** | `contract.ts` review in 5.1: no DTO field carries keys or ciphertext (the single exception is the link QR payload, see §8). Sol's "prove there's no plaintext" tests: the UI bundle doesn't import any crypto library, and IPC payloads captured in the E2E run hold no ciphertext or keys. Tauri capabilities audit: no fs or shell plugins for the UI |
| **6. No telemetry, no third-party hosts** | 5.2 flags network-calling and telemetry packages. 5.4 network capture: the app connects only to the configured server. CSP audit: no remote URLs, no CDN |
| **7. Never log secrets** | 2.2 canary also asserts that logs contain no canary, token or base64 of the ciphertext. Test (5.3): run the full flow with logging at the most verbose level, then grep the client and server logs for the canary, the session token, KeyPackage bytes and private-key bytes. 5.1 audit of every `tracing` and `log` call site |
| **8. Key changes are visible** | `crates/core` test (1.1, extended in 5.3): change a contact's identity key, then assert that state becomes `key_changed`, the verified state is cleared, and a `key_changed` event and a system message appear. Test: leaves under the new key are rejected. Sol E2E: the warning UI shows. 5.1 audit for any path that sets "verified" without `markVerified` |
| **9. Fail closed** | Negative tests required by AGENTS.md: wrong key, tampered ciphertext, stale epoch (409 → retry), removed member can't decrypt, invalid credential or device list rejected, unknown `ContentType` dropped. Each one asserts the message is dropped with an error and nothing is sent in the clear. 5.1 audit: no code path sends anything except MLS ciphertext to `/v1/groups/*` |

## 7. Residual risks to state to users

- Without comparing safety numbers, a malicious server can intercept a new conversation.
- The server knows who talks to whom, how much and when.
- A newly linked device can't read older messages. A removed member keeps what they already
  received.
- Anyone who controls the Windows account controls the app's data.

## 8. Open questions

- **App lock.** How `lock` and `unlock` in `contract.ts` protect the store: is the keychain
  enough, or should there be an optional OS prompt (Windows Hello) or a local passphrase? The
  stolen-device row in §5 depends on the answer.
- **Link secret in the UI.** The device-link QR (P§9.1) carries an ephemeral, single-use link
  secret and HPKE public key. They reach the UI as a pre-rendered QR image and, on the new
  device, as pasted `vaultlink:` text. That is a narrow exception to rule 5, and the user needs
  to accept it, or we need a design that keeps the secret out of the WebView.
- Items that change the threat surface, from PROTOCOL.md §14: OQ-3 (`IK` on linked devices),
  OQ-4 (handshake wire format and routing trust), OQ-5 (dev transport), OQ-8 (account
  recovery), OQ-9 (last-resort KeyPackage), OQ-11 (group permissions), OQ-15 (accepting a
  changed key).
