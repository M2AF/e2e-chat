# Vault Chat threat model, v1

Status: draft. Step 0.4 (DeepSeek review) reviewed it, and step 0.5 folded in the accepted
findings (ids in brackets). `docs/PLAN.md` §2 and `AGENTS.md` are the source of truth.
`docs/PROTOCOL.md` holds the mechanisms; section numbers like "P§6.4" point into it. Items
marked **USER DECISION REQUIRED** are the user's to decide.

## 1. Promises

Enforced by the rules in `AGENTS.md` and tested in phase 5:

1. **Confidentiality.** Only the sender's and recipients' devices can read a message. The
   server, its operator, its database and the network can't.
2. **No backdoor.** No key escrow, no admin decrypt path, no plaintext or key logging, no
   telemetry.
3. **Forward secrecy.** A key stolen today doesn't decrypt yesterday's messages.
   **Post-compromise security** is per device: once the compromised device's own next
   self-update or commit replaces its leaf keys (or it is removed), the stolen keys stop
   working. Another member's commit doesn't heal it. Devices self-update every
   `MLS_UPDATE_INTERVAL` with activity, and after every link or revoke (P§6.3) [P-7, G-16].
4. **Visible key changes.** A contact's identity-key change is always shown, and a verified
   state is never silently kept or reset. Sending to that contact is blocked until the user
   accepts the new key, which never marks it verified (P§10.3) [C-1].
5. **Fail closed.** A failed verification, decryption or epoch check gives an error and drops
   the message. The client never sends unencrypted.

## 2. What the server still learns (v1, stated honestly)

PLAN §2 summarises this list; this is the full statement, made concrete by P§13.1 [P-6]:

- Account usernames, and each account's identity public key. Whether a username exists, to
  anyone, through sign-up and the availability check (rate-limited per IP) [M-11].
- Which devices exist (device ids and public signature keys) and when each was added or
  revoked.
- **Link events** [M-4]: when an account starts, completes or cancels a device link, and the IP
  address of the new device during linking.
- Who is in which group, at device level, since MLS routing needs it. It also learns when
  membership changes and how many commits a group has (its epoch). `group_id`, epoch and
  content type travel in the clear in every `PrivateMessage` header [M-8].
- **Sender attribution** [M-1]: which device submitted each commit and message, because every
  submission is authenticated. Queue entries carry no sender id, but the server knows it.
- Message sizes, after padding to `MLS_PADDING_BLOCK` (256 B) buckets, and timing: who sends
  to which group, when [M-8]. Receipts are padded like text, but their small size and their
  timing right after a message can still mark them as receipts.
- **Presence** [M-2, M-10]: when each device connects, disconnects, fetches and acks. **Read
  timing** [M-3]: when a device sends read receipts to a chat, which shows roughly when the user
  opened it.
- **Contact intent** [M-5]: who looks up which username or user id, and who claims whose
  KeyPackages (which happens when a chat is created or a member added).
- **The derived social graph** [M-6]: combining the above, who talks to whom, how often, in
  which groups, and from which devices.
- IP addresses, while connections are open. They are used in memory for rate limits and never
  stored (P§13.2).

Sealed sender and metadata hiding are v2 (§9).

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
| Message plaintext (text, receipts, group titles) | Sender's and recipients' devices, in the local store | MLS `PrivateMessage` on the wire. Encrypted local store at rest (mechanism is OQ-1, USER DECISION REQUIRED) |
| Identity private key `IK` | Device local store | Never leaves the user's devices unencrypted. Which devices hold it is OQ-3 (USER DECISION REQUIRED) |
| Device signature keys `DSK`, HPKE init keys | Device local store | Never leave the device. Init keys deleted on use (P§6.6) |
| MLS epoch and group secrets, sender-ratchet state | Device memory and local store (P§1.4) | OpenMLS. Deleted as epochs advance (forward secrecy) |
| Local DB key | OS keychain (`keyring`) | Bound to the Windows user account (DPAPI). Zeroized in memory on lock |
| Verified states and pinned identity keys | Local store | Never sent to the server |
| Session tokens | Device memory, server stores the hash | Short TTL, never logged, never in URLs |
| Link secret | E's QR image and OS clipboard, then N's clipboard, for at most `LINK_SESSION_TTL` | Single use, never persisted, zeroized, kept out of the WebView's JavaScript under the contract's current option (OQ-13) |
| Social graph metadata | Server | **Not protected** in v1 (§2) |

## 5. Adversaries

| Adversary | Capabilities | Mitigation | What remains |
| --- | --- | --- | --- |
| **Network attacker** | Reads, changes, replays and drops traffic | TLS 1.3 (rustls) to the configured server only; `http://` never accepted (P§2, OQ-5). MLS end-to-end encryption and authentication inside it. Signed auth challenge bound to the origin (P§4.1) | Timing and sizes visible to the TLS observer. Denial of service |
| **Server operator / compromised server** | Everything the server stores and sees (§2). Can serve false keys, device lists or KeyPackages, reorder or drop messages, lie about routing, forge `rejoin_request` entries | Holds no plaintext or private keys (P§13). Device lists signed by `IK` and pinned (P§3.3). Leaf and Welcome validation fail closed (P§3.3, P§6.6). MLS detects tampering and replay. Safety numbers detect a swapped key. Key changes are warned about (P§10.3). Forged rejoin requests only cause a validated Remove+Add of a real device, rate-limited (P§6.7) | Trust-on-first-use man-in-the-middle on unverified contacts (§3). Learns all of §2. Can refuse service. Can drain KeyPackages (rate limits only slow other users down) |
| **Database thief** (gets the server DB file) | Offline copy of P§13.1 | Only public keys, ciphertext, routing and token **hashes**. Queue expires after 30 days | Same metadata as the operator, for the stolen time window |
| **Stolen device, powered off** | The disk image | Encrypted local store. DB key in the Windows Credential Manager, protected by DPAPI under the user's Windows credentials | DPAPI protects the key only as well as the Windows login does. Without full-disk encryption (BitLocker), an offline attacker who can recover or brute-force the Windows password, or a local account with no password, gets the DB key [A-12]. Users must be told to enable BitLocker (§7) |
| **Stolen device, signed in to Windows, app locked** | Live Windows session | `lock` drops the DB key from app memory. **But** while the key stays in the keychain, `unlock` with no user secret is a curtain, not a control: anyone at the session can unlock [A-13]. Windows Hello or a passphrase is §8 (USER DECISION REQUIRED) | Everything on the device, until a real unlock factor exists |
| **Stolen device, unlocked** | Live app | Revoke it from another device (P§9.3): its sessions end, its queue is deleted, and it is removed from every group by commit | Reads everything until it is revoked. History already on it stays readable. Under OQ-3 option (b) it also holds `IK` and can sign device lists until the user revokes it and rotates (a key change) |
| **Observer of the link QR or clipboard** [M-4] | Sees E's screen, a screenshot, screen sharing, or the clipboard (including clipboard history or a clipboard-sync service) during linking | Link secret is single use, expires after `LINK_SESSION_TTL`, and the first request wins (P§9.1). The code compare on both screens catches a link hijacked by someone else's device. Rust clears the clipboard after use | An observer who also beats N to the server can start a hijack. The user sees mismatched codes, or a code on E with no matching N, and must cancel. Clipboard history on Windows can keep the URI after it is cleared (§7) |
| **Malicious group member** | Legitimate member with its own keys | MLS authenticates the sender from the leaf, so content can't name another sender. Receivers validate every leaf (P§3.3). Epoch ordering (P§6.4). Server frame-checks every submission (P§6.4) | Can read and leak the group's messages (inherent). Can spam. Under `PrivateMessage` commits (OQ-4): can misdeclare `removed_device_ids` and cut a device off from delivery while it stays in the tree [A-09], or submit a commit nobody can process and wedge the group [G-08]. Both are detected and repaired by rejoin or recreate (P§6.7), but not attributed. May be able to add or remove members (OQ-11) |
| **Removed member** | Kept the old group state and keys | The remove commit advances the epoch. New epoch secrets are unknown to the removed leaf. The server stops routing to it, and accepts content only at the current epoch, so nothing new is encrypted under keys it holds | Messages from before removal stay readable to it (inherent) |

## 6. How each no-backdoor rule is tested

Step 5.1 is DeepSeek Pro's audit, 5.2 the dependency review, 5.3 Opus's fixes plus regression
tests, and 5.4 Sol's independent backdoor hunt. Tests from earlier phases that phase 5 re-runs
and extends are listed too.

| AGENTS.md rule | How it is tested |
| --- | --- |
| **1. Server never sees plaintext** | 2.2 canary integration test: send `CANARY-7f3a…` and assert it isn't in the SQLite file, the server logs or captured responses. 5.4 repeats this against the running server and two apps, and greps the DB, logs and a network capture. 5.1 audits `crates/server`: its only MLS code is the parsing module of P§1.2 (KeyPackage and header checks), with no decrypt, group-join or content-parse path |
| **2. No key escrow** | 5.1 audit: every outbound request type in `crates/proto` checked, so that no field carries private-key material (only public keys, KeyPackages, signatures, MLS ciphertext and HPKE-sealed link blobs). Test (5.3): serialize every request type built during the 2.2 flows and assert that none contains the bytes of any local private key. 5.4 greps the server DB for client private-key bytes exported from a test build's store |
| **3. No hidden code paths** | 5.1 source audit: no admin or debug routes, no env vars or `cfg` features that alter crypto, ciphersuite, verification, TLS or logging, no hard-coded member or device ids. 5.1 audit line: groups are created with no `external_senders`, and the client rejects external proposals, external commits and non-member senders [G-05]. Test (5.3): the server route table equals P§2.1 exactly. Test: group membership after create, add, remove, leave and rejoin equals exactly the intended devices. Test (1.1): an external commit and an external-sender proposal are rejected. Test (5.1/5.4): a release build refuses `http://` and an untrusted certificate [P-2]. 5.4 searches the source for decrypt or log paths |
| **4. No home-made crypto** | 5.2 dependency review, as a `cargo-deny` check (5.3): for each crate in the workspace, its **direct** dependencies must match P§1.2 for crypto, and any crypto crate reached transitively must be on an explicit allowlist (e.g. what `openmls_rust_crypto` pulls in). A new direct crypto dependency, or a new transitive one off the allowlist, fails the check [A-08]. Each crypto crate is reviewed before the phase that first introduces it, not only at 5.2 [A-14]. 5.1 audit for hand-rolled primitives (custom XOR, KDF, MAC or RNG code) |
| **5. Crypto stays in Rust** | `contract.ts` review in 5.1: no DTO field carries keys, ciphertext or the device-link secret. The link QR reaches the UI only as an opaque image URL served by Rust, and the link URI moves only between Rust and the OS clipboard (OQ-13). 3.1 must show that the image is cross-origin for the page, so script can't read its pixels. Sol's "prove there's no plaintext" tests: the UI bundle doesn't import any crypto library, and IPC payloads captured in the E2E run hold no ciphertext, keys or `vaultlink:` URIs. Tauri capabilities audit: no fs, shell or clipboard plugin for the UI |
| **6. No telemetry, no third-party hosts** | 5.2 flags network-calling and telemetry packages. 5.4 network capture: the app connects only to the configured server. CSP audit: no remote URLs, no CDN |
| **7. Never log secrets** | 2.2 canary also asserts that logs contain no canary, token or base64 of the ciphertext. Test (5.3): run the full flow with logging at the most verbose level, then grep the client and server logs for the canary, the session token, KeyPackage bytes, link URIs and private-key bytes. 5.1 audit of every `tracing` and `log` call site. 5.1 audit: the UI never displays a server `message` string (P§11) [A-07] |
| **8. Key changes are visible** | `crates/core` test (1.1, extended in 5.3): change a contact's identity key, then assert that state becomes `key_changed`, the verified state is cleared, a `key_changed` event and a system message appear, and `sendMessage` to that contact rejects with `KEY_CHANGED`. `acceptKeyChange` with stale digits fails, and a successful one sets `unverified`, never `verified` [C-1]. Test: leaves under the new key are rejected until accepted. Sol E2E: the warning UI shows. 5.1 audit for any path that sets "verified" without `markVerified` |
| **9. Fail closed** | Negative tests required by AGENTS.md: wrong key, tampered ciphertext, stale epoch (409 → retry), removed member can't decrypt, invalid credential or device list rejected, unknown `ContentType` dropped. Plus, from 0.5: a second Welcome for a used KeyPackage, a Welcome with a tampered tree, a bad foreign leaf, a duplicate leaf or a known `group_id` (P§6.6) [G-01, G-02, G-03]; an UpdatePath that changes credential identity (P§3.3) [G-04]; non-empty `authenticated_data` [G-17]; a replayed queue entry or ciphertext, including after a restart (P§1.4, P§7) [G-06, G-07]. Each one asserts the message is dropped with an error and nothing is sent in the clear. 5.1 audit: no code path sends anything except MLS ciphertext to `/v1/groups/*` |

## 7. Residual risks to state to users

- Without comparing safety numbers, a malicious server can intercept a new conversation.
- The server knows who talks to whom, how much, when, from which device, and when you are
  online (§2).
- A newly linked device can't read older messages. A removed member keeps what they already
  received.
- A device that was cut off, or whose queue overflowed, and then rejoins a chat misses the
  messages sent in between. The chat says so (P§6.7).
- A stolen key keeps working until the stolen device's own leaf is replaced, by its own
  update or by revoking it (§1).
- Anyone who controls the Windows account controls the app's data. Turn on BitLocker: without
  it, a stolen powered-off PC is only as safe as its Windows password [A-12].
- Until there is an unlock factor (§8), "lock" hides the app from a casual look; it doesn't
  stop someone at your signed-in PC [A-13].
- While linking a device, the link is on your screen and clipboard. Anyone who sees or copies it
  in the next few minutes could try to link their own device; always compare the codes. Windows
  clipboard history or cloud clipboard can keep a copy after the app clears it [P-3].
- If the user picks OQ-3 option (b), stealing any one of your devices gives the thief your
  identity key until you rebuild the account.

## 8. Open questions

The protocol-level decisions are in P§14. The ones that change this threat model:

- **App lock. USER DECISION REQUIRED (before step 3.1)** [A-13]. How `lock` and `unlock`
  protect the store: (a) keychain only, a curtain, as stated in §5 and §7; (b) Windows Hello
  gating the release of the DB key; (c) a local passphrase that wraps the DB key (Argon2id
  would be a new crypto crate under rule 4). The stolen-device rows in §5 depend on it.
- **Link secret path. USER DECISION REQUIRED** (P OQ-13) [P-3, P-4, C-2]. `contract.ts`
  currently models the option that keeps the secret out of JavaScript (Rust-rendered QR,
  Rust-side clipboard copy and read). A paste box on the new device would be a narrow,
  consented exception to rule 5.
- **Local store encryption. USER DECISION REQUIRED** (P OQ-1) [P-1]: SQLCipher with vendored
  OpenSSL, or SQLite plus per-record AEAD.
- **Dev transport. USER DECISION REQUIRED** (P OQ-5) [P-2].
- **`IK` on linked devices. USER DECISION REQUIRED** (P OQ-3) [A-01].
- **Commit wire format and routing trust. USER DECISION REQUIRED** (P OQ-4) [G-08, A-09].
- **Group size. USER DECISION REQUIRED** [A-04, P-8]: `MAX_GROUP_DEVICES` 200 with
  `MAX_DEVICES_PER_USER` 5 caps a group at 40 users with all devices linked.
- **Receipt semantics. USER DECISION REQUIRED** (P OQ-16) [P-5].
- Other open items that change the threat surface: OQ-8 (account recovery), OQ-9
  (last-resort KeyPackage), OQ-11 (group permissions, USER DECISION REQUIRED).

## 9. Deferred to v2

Valid findings from step 0.4 that are out of v1 scope. Each is stated as a v1 residual risk in
§2 or §7.

- **Sealed sender** [M-1]: hide which device submitted each message from the server.
- **Presence and timing hiding** [M-2, M-3, M-10]: batched or delayed acks and receipts, cover
  traffic, so connection and read timing reveal less.
- **Private contact discovery** [M-5, M-6, M-11]: lookups and KeyPackage claims that don't
  reveal who is looking for whom, and username enumeration resistance beyond rate limits.
- **Length hiding beyond 256 B buckets** [M-8]: larger or exponential padding buckets, and
  receipts padded to look like typical text.
- **Key transparency**: catch a lying server without manual safety-number comparison (already
  PLAN §7).
- **Hardware-bound DB key** [A-12]: a TPM-backed key, so the store doesn't depend on DPAPI and
  the Windows password alone.
- **Automatic removal of stale leaves** [G-16]: v1 only flags a device that hasn't updated for
  `MLS_STALE_LEAF_AGE` (RFC 9420 §3.2 "members that don't update SHOULD eventually be removed").
- **Attributable repair of wedged groups**: if v1 keeps `PrivateMessage` commits (OQ-4), finding
  out who sent an unprocessable commit.
