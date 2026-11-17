/**
 * Vault Chat: the UI <-> Tauri command contract.
 *
 * Only Opus changes this file (AGENTS.md, "Layout and ownership").
 * Wire-level behaviour lives in docs/PROTOCOL.md. Undecided points are
 * listed there under "Open questions" and are not modelled here.
 *
 * Rules this contract upholds:
 *  - The UI never receives keys, KeyPackages, ciphertext or the device-link
 *    secret (AGENTS.md rule 5). DTOs carry plaintext only so it can be
 *    displayed. The device-link QR reaches the UI only as an opaque image URL
 *    served by Rust, and the `vaultlink:` URI moves only between Rust and the
 *    OS clipboard. This is the least-weakening option of PROTOCOL.md OQ-13,
 *    which is a USER DECISION; if the user picks a paste box instead,
 *    `JoinDeviceLinkRequest` gains a `linkUri` field.
 *  - Every command returns a Promise that rejects with a `VaultError`, and
 *    only with a `VaultError`. The UI shows a fixed local string per error
 *    `code` and never displays `message` (PROTOCOL.md §11).
 *  - Failures fail closed (rule 9). An undecryptable message is never handed
 *    to the UI. A `decryption_failed` event is emitted instead.
 *
 * Types and constant name lists only. Adapters (mock.ts, tauri.ts) implement
 * `VaultApi`.
 */

/**
 * Bumped whenever this contract changes in a way that breaks adapters. Still 1:
 * the step 0.5 changes landed before any adapter existed.
 */
export const CONTRACT_VERSION = 1 as const;

/**
 * Client-side limits the UI may check before calling a command (PROTOCOL.md
 * §12). The Rust side enforces them again; these are for form validation only.
 */
export const LIMITS = {
  MAX_TEXT_BYTES: 16 * 1024,
  MAX_GROUP_TITLE_BYTES: 256,
  MAX_DEVICE_LABEL_BYTES: 64,
  USERNAME_MIN_LEN: 3,
  USERNAME_MAX_LEN: 32,
  SAFETY_NUMBER_DIGITS: 60,
  LINK_CODE_DIGITS: 6,
} as const;

// ---------------------------------------------------------------------------
// Primitive aliases
// ---------------------------------------------------------------------------

/** Lowercase hyphenated UUIDv4 of a user account. */
export type UserId = string;
/** Lowercase hyphenated UUIDv4 of one device (one MLS leaf). */
export type DeviceId = string;
/** Local id of a chat (1:1 or group). Maps to one MLS group. */
export type ChatId = string;
/**
 * Id of a message. For text messages it is the same on every member's device.
 * For system messages it is local to this device: two devices never share a
 * system message id.
 */
export type MessageId = string;
/** Id of an in-progress device-link session. */
export type LinkId = string;
/** Unix time in milliseconds, UTC. */
export type TimestampMs = number;

// ---------------------------------------------------------------------------
// Session, onboarding, lock
// ---------------------------------------------------------------------------

/** The account on this device. Contains no key material. */
export interface AccountDto {
  readonly userId: UserId;
  readonly username: string;
  readonly deviceId: DeviceId;
  /** This device's local label. Never sent to the server. */
  readonly deviceLabel: string;
  /** Origin of the server this account lives on. */
  readonly serverUrl: string;
}

export type SessionState =
  /** No server configured yet. */
  | { readonly status: "needs_server" }
  /** Server configured, no account on this device: show sign-up or link. */
  | { readonly status: "no_account"; readonly server: ServerConfigDto }
  /**
   * Account exists but the local store is locked. Account details live in the
   * encrypted store, so none are available until unlock.
   */
  | { readonly status: "locked" }
  | { readonly status: "unlocked"; readonly account: AccountDto };

export interface SignUpRequest {
  readonly username: string;
  /** Local label for this device. Never sent to the server. */
  readonly deviceLabel: string;
}

export type UsernameAvailability =
  | { readonly status: "available" }
  | { readonly status: "taken" }
  | { readonly status: "invalid"; readonly reason: UsernameInvalidReason };

export type UsernameInvalidReason = "too_short" | "too_long" | "bad_characters";

export type LockState = "locked" | "unlocked";

// ---------------------------------------------------------------------------
// Server configuration
// ---------------------------------------------------------------------------

export interface ServerConfigDto {
  /** Origin of the one server this app talks to, e.g. "https://chat.example.org". */
  readonly url: string;
  /**
   * Highest wire version both sides support, from `GET /v1/meta`, or null if
   * the server hasn't been reached yet.
   */
  readonly protocolVersion: number | null;
}

/**
 * Allowed only in session states `needs_server` and `no_account` (before sign-up
 * or linking); otherwise rejects with `ALREADY_SIGNED_UP`. The URL MUST use
 * `https`. Any other scheme, `http://` included, rejects with
 * `INVALID_INPUT { field: "url" }` in every build (PROTOCOL.md §2, OQ-5).
 */
export interface SetServerConfigRequest {
  readonly url: string;
}

// ---------------------------------------------------------------------------
// Contacts and verification
// ---------------------------------------------------------------------------

/**
 * - `unverified`: identity key pinned, safety number not compared.
 * - `verified`: the user marked the current safety number as verified.
 * - `key_changed`: the identity key differs from the pinned one. Any
 *   previous verification has been cleared (AGENTS.md rule 8). Sending to
 *   chats with this contact is blocked until `acceptKeyChange`.
 */
export type VerificationState = "unverified" | "verified" | "key_changed";

export interface ContactDto {
  readonly userId: UserId;
  readonly username: string;
  readonly verification: VerificationState;
}

/**
 * Looks a user up without pinning their identity key. Keys are pinned only
 * when a chat with the user is created or joined, or their safety number is
 * shown (PROTOCOL.md §3.3). For a user who isn't pinned yet, `verification`
 * is `unverified`.
 */
export interface LookupUserRequest {
  readonly username: string;
}

export interface SafetyNumberDto {
  readonly userId: UserId;
  readonly username: string;
  /**
   * 60 decimal digits, no separators. While `verification` is `key_changed`,
   * this is the number for the **new**, not yet accepted, key.
   */
  readonly digits: string;
  /** The same digits split into 12 groups of 5, for display. */
  readonly groups: readonly string[];
  /**
   * QR code rendered by the Rust side, as a `data:image/png;base64,...` URL
   * for an `<img>`. It encodes only hashes of public identity keys
   * (PROTOCOL.md §10.1).
   */
  readonly qrImageDataUrl: string;
  readonly verification: VerificationState;
  /** When the key change was detected, if `verification` is `key_changed`. */
  readonly keyChangedAt: TimestampMs | null;
}

export interface SafetyNumberRequest {
  readonly userId: UserId;
}

export interface MarkVerifiedRequest {
  readonly userId: UserId;
  /**
   * The `digits` the user compared. If the key changed in the meantime, the
   * command rejects with `KEY_CHANGED` and nothing is marked. This is a
   * freshness guard, not a security control: verification rests on the user
   * comparing the number out of band (PROTOCOL.md §10.2).
   */
  readonly digits: string;
}

/**
 * Accept a contact's changed identity key (PROTOCOL.md §10.3). Allowed only
 * while the contact is `key_changed`. `digits` must be the current safety
 * number for the new key (same freshness guard as `markVerified`), otherwise
 * it rejects with `KEY_CHANGED` and nothing changes. The contact becomes
 * `unverified`, never `verified`. Broken chats with the contact are then
 * resynced in the background.
 */
export interface AcceptKeyChangeRequest {
  readonly userId: UserId;
  readonly digits: string;
}

export interface ClearVerifiedRequest {
  readonly userId: UserId;
}

// ---------------------------------------------------------------------------
// Chats and messages
// ---------------------------------------------------------------------------

export type ChatKind = "direct" | "group";

/**
 * Whether this device can use the chat (PROTOCOL.md §6.3, §6.7).
 * - `active`: normal.
 * - `resyncing`: a rejoin or recreate is in progress. Can't send.
 * - `broken`: this device fell out of step with the group (failed commit,
 *   queue overflow, cut off from delivery). Can't send. Offer `resyncChat`.
 * - `left`: this account left the group. Read only.
 * - `removed`: another member removed this account. Read only.
 * History already on the device stays readable in every state.
 */
export type ChatState = "active" | "resyncing" | "broken" | "left" | "removed";

export interface MessagePreviewDto {
  readonly messageId: MessageId;
  readonly senderUsername: string;
  readonly fromSelf: boolean;
  /** Plaintext, truncated by the Rust side for list display. */
  readonly text: string;
  readonly sentAt: TimestampMs;
}

export interface ChatSummaryDto {
  readonly chatId: ChatId;
  readonly kind: ChatKind;
  /** The peer's username for `direct` chats, the group title for `group` chats. */
  readonly title: string;
  /** Set only for `direct` chats. */
  readonly peer: ContactDto | null;
  readonly memberCount: number;
  readonly lastMessage: MessagePreviewDto | null;
  readonly unreadCount: number;
  readonly updatedAt: TimestampMs;
  /**
   * True while any member is `key_changed`. Sending rejects with `KEY_CHANGED`
   * until that key is accepted (`acceptKeyChange`).
   */
  readonly hasKeyChange: boolean;
  readonly state: ChatState;
}

/**
 * Status of a message this device sent.
 * - `sending`: queued locally or in flight.
 * - `sent`: the server accepted it (HTTP 202).
 * - `delivered` / `read`: encrypted receipts came back (PROTOCOL.md §6.1).
 *   One aggregated status per message. How group receipts are aggregated is
 *   OQ-16 (USER DECISION); this type works for either rule.
 * - `failed`: not sent. Nothing was ever sent unencrypted.
 */
export type OutgoingStatus = "sending" | "sent" | "delivered" | "read" | "failed";

export interface MessageSenderDto {
  readonly userId: UserId;
  readonly username: string;
  /** Sent by this account, from any of its devices. */
  readonly fromSelf: boolean;
  /** Sent by this very device. Implies `fromSelf`. */
  readonly fromThisDevice: boolean;
}

export interface TextMessageDto {
  readonly type: "text";
  readonly messageId: MessageId;
  readonly chatId: ChatId;
  readonly sender: MessageSenderDto;
  /** Plaintext for display only. */
  readonly text: string;
  readonly sentAt: TimestampMs;
  readonly receivedAt: TimestampMs | null;
  /** Set for messages from this account, null for incoming ones. */
  readonly status: OutgoingStatus | null;
  /** Why sending failed. Set only when `status` is `failed`. */
  readonly failureCode: VaultErrorCode | null;
}

export type SystemEventDto =
  | { readonly kind: "chat_created"; readonly by: MessageSenderDto }
  | {
      readonly kind: "members_added";
      readonly by: MessageSenderDto;
      readonly members: readonly ContactDto[];
    }
  | {
      readonly kind: "member_removed";
      readonly by: MessageSenderDto;
      readonly member: ContactDto;
    }
  /** A member left the group themselves (PROTOCOL.md §6.3). */
  | { readonly kind: "member_left"; readonly member: ContactDto }
  | { readonly kind: "key_changed"; readonly contact: ContactDto }
  /** The user accepted a contact's new key. The contact is now `unverified`. */
  | { readonly kind: "key_change_accepted"; readonly contact: ContactDto }
  | { readonly kind: "decryption_failed"; readonly reason: DecryptFailureReason }
  /**
   * This device rejoined or recreated the chat (PROTOCOL.md §6.7). Messages
   * sent while it was out of step may be missing.
   */
  | { readonly kind: "chat_resynced"; readonly mode: ResyncMode };

export interface SystemMessageDto {
  readonly type: "system";
  /** Local to this device (see `MessageId`). */
  readonly messageId: MessageId;
  readonly chatId: ChatId;
  readonly event: SystemEventDto;
  readonly at: TimestampMs;
}

export type MessageDto = TextMessageDto | SystemMessageDto;

/**
 * Position in a chat's history. Messages are ordered by `sentAt`, then by
 * `messageId`, so the cursor stays stable when two messages share a time.
 * For system messages, `sentAt` is their `at`.
 */
export interface MessageCursor {
  readonly sentAt: TimestampMs;
  readonly messageId: MessageId;
}

export interface MessagePageDto {
  /** Oldest first. */
  readonly messages: readonly MessageDto[];
  /** Pass as `before` to load older messages, or null if this is the start of the chat. */
  readonly nextBefore: MessageCursor | null;
}

export interface OpenChatRequest {
  readonly chatId: ChatId;
  /** Page size. The Rust side caps it. */
  readonly limit: number;
}

export interface OpenChatResult {
  readonly chat: ChatSummaryDto;
  readonly page: MessagePageDto;
}

export interface ListMessagesRequest {
  readonly chatId: ChatId;
  /** Load messages strictly older than this, or the newest page if null. */
  readonly before: MessageCursor | null;
  /** Page size. The Rust side caps it. */
  readonly limit: number;
}

/**
 * Rejects with `KEY_CHANGED` while the chat has an unaccepted key change, and
 * with `CHAT_BROKEN` unless the chat's state is `active`.
 */
export interface SendMessageRequest {
  readonly chatId: ChatId;
  /** UTF-8 text, at most `LIMITS.MAX_TEXT_BYTES` (PROTOCOL.md §12). */
  readonly text: string;
}

export interface MarkReadRequest {
  readonly chatId: ChatId;
  /** Everything up to and including this message is marked read. */
  readonly upTo: MessageId;
}

export interface CreateDirectChatRequest {
  readonly username: string;
}

export interface CreateGroupRequest {
  readonly title: string;
  /** Other users to add. The creator's own devices are added automatically. */
  readonly usernames: readonly string[];
}

/**
 * - `rejoin`: ask another member's device to re-add this device (needs a
 *   healthy group).
 * - `recreate`: start a new MLS group with the same members, shown in place of
 *   this chat. Re-adds every member. The UI must get the user's confirmation
 *   first. Offered once a rejoin has had no answer for REJOIN_TIMEOUT.
 */
export type ResyncMode = "rejoin" | "recreate";

/** Repair a `broken` chat (PROTOCOL.md §6.7). The chat moves to `resyncing`. */
export interface ResyncChatRequest {
  readonly chatId: ChatId;
  readonly mode: ResyncMode;
}

// ---------------------------------------------------------------------------
// Group membership
// ---------------------------------------------------------------------------

export interface GroupMemberDto {
  readonly contact: ContactDto;
  readonly isSelf: boolean;
  /** How many devices (MLS leaves) this member has in the group. */
  readonly deviceCount: number;
  /**
   * How many of those devices haven't updated their keys for
   * MLS_STALE_LEAF_AGE (PROTOCOL.md §6.3). Shown as a warning only.
   */
  readonly staleDeviceCount: number;
}

export interface GroupInfoDto {
  readonly chatId: ChatId;
  readonly kind: ChatKind;
  readonly title: string;
  readonly members: readonly GroupMemberDto[];
  readonly createdAt: TimestampMs;
}

export interface GroupInfoRequest {
  readonly chatId: ChatId;
}

export interface AddMembersRequest {
  readonly chatId: ChatId;
  readonly usernames: readonly string[];
}

/** Removes every device of that user. Who may do this is OQ-11 (USER DECISION). */
export interface RemoveMemberRequest {
  readonly chatId: ChatId;
  readonly userId: UserId;
}

/**
 * Leave a group from all of this account's devices (PROTOCOL.md §6.3). The
 * chat becomes `left` at once; another member commits the removal later.
 * Whether the UI offers this in v1 is OQ-12.
 */
export interface LeaveGroupRequest {
  readonly chatId: ChatId;
}

// ---------------------------------------------------------------------------
// Devices and device linking
// ---------------------------------------------------------------------------

export interface DeviceDto {
  readonly deviceId: DeviceId;
  /**
   * Local label, kept only on this device. Always set for the current device
   * (it equals `AccountDto.deviceLabel`). Null for another device until the
   * user names it here with `renameDevice`, or the label arrives at link time.
   * Syncing labels between devices is OQ-7.
   */
  readonly label: string | null;
  readonly isCurrent: boolean;
  readonly addedAt: TimestampMs;
}

export interface RevokeDeviceRequest {
  readonly deviceId: DeviceId;
}

/** Sets a local label. Never sent to the server. At most `LIMITS.MAX_DEVICE_LABEL_BYTES`. */
export interface RenameDeviceRequest {
  readonly deviceId: DeviceId;
  readonly label: string;
}

/**
 * On the existing device: what to show the new device. Carries no link
 * secret. How the link reaches the new device is OQ-13 (USER DECISION).
 */
export interface DeviceLinkOfferDto {
  readonly linkId: LinkId;
  /**
   * URL of the QR image, served by the Rust side. Use it only as an `<img>`
   * `src`. The string is an opaque handle and holds no part of the link, and
   * the image is cross-origin to the page, so script can't read its pixels.
   */
  readonly qrImageUrl: string;
  readonly expiresAt: TimestampMs;
}

/** Existing device: Rust copies the `vaultlink:` URI to the OS clipboard. */
export interface CopyDeviceLinkRequest {
  readonly linkId: LinkId;
}

/**
 * On the new device, instead of `signUp`. Rust reads the `vaultlink:` URI from
 * the OS clipboard, then clears it. The URI never passes through the UI.
 * Rejects with `LINK_INVALID` if the clipboard holds no valid link, or the
 * link names a server other than the configured one.
 */
export interface JoinDeviceLinkRequest {
  /** Local label for this device. Never sent to the server. */
  readonly deviceLabel: string;
}

export type DeviceLinkStage =
  /** Existing device: waiting for the new device to answer. */
  | "waiting_for_device"
  /** Both devices: compare `code`, then confirm on the existing device. */
  | "compare_code"
  /** Existing device: confirmed, adding the new device to every chat. */
  | "adding_to_chats"
  | "completed"
  | "cancelled"
  | "expired";

export interface DeviceLinkStatusDto {
  readonly linkId: LinkId;
  readonly stage: DeviceLinkStage;
  /** `LIMITS.LINK_CODE_DIGITS` decimal digits. Set only at stage `compare_code`. */
  readonly code: string | null;
  /**
   * Existing device, stages `adding_to_chats` and `completed`: chats the new
   * device hasn't been added to yet. Each chat is added separately and retried
   * in the background, so a link can complete with some still pending
   * (PROTOCOL.md §9.1). Empty on the new device.
   */
  readonly pendingChatIds: readonly ChatId[];
}

export interface ConfirmDeviceLinkRequest {
  readonly linkId: LinkId;
  /** False when the codes didn't match. That cancels the link. */
  readonly codesMatch: boolean;
}

export interface CancelDeviceLinkRequest {
  readonly linkId: LinkId;
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

export type ThemePreference = "system" | "light" | "dark";

export interface SettingsDto {
  readonly theme: ThemePreference;
  /** Send encrypted read receipts. Delivery receipts are always sent. */
  readonly sendReadReceipts: boolean;
}

export type SettingsPatch = Partial<SettingsDto>;

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

export type SyncState =
  | { readonly status: "offline"; readonly retryAt: TimestampMs | null }
  | { readonly status: "connecting" }
  | { readonly status: "syncing"; readonly pending: number }
  | { readonly status: "up_to_date"; readonly at: TimestampMs }
  /** Sync stopped on an error the core can't retry past by itself, e.g. `AUTH_FAILED`. */
  | {
      readonly status: "error";
      readonly code: VaultErrorCode;
      readonly retryAt: TimestampMs | null;
    };

/** What this build speaks. */
export interface VersionInfoDto {
  /** Equals `CONTRACT_VERSION` in the Rust build, so a mismatched UI can be detected. */
  readonly contractVersion: number;
  /** `PROTO_VERSION` the core speaks (PROTOCOL.md §2). */
  readonly protocolVersion: number;
  readonly appVersion: string;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export type DecryptFailureReason =
  /** MLS rejected the ciphertext (tampered, wrong key, or replayed). */
  | "invalid_ciphertext"
  /** The message's epoch is too old, or a commit before it is missing. */
  | "epoch_unavailable"
  /** The sender's leaf failed credential or device-list validation. */
  | "invalid_credential"
  /** Decrypted, but the content couldn't be parsed or its type is unknown. */
  | "invalid_content";

interface ErrorBase<C extends string> {
  readonly code: C;
  /**
   * English text for local logs only. Never contains secrets. The UI never
   * displays it; it shows a fixed local string per `code` (PROTOCOL.md §11).
   */
  readonly message: string;
}

export type VaultError =
  | (ErrorBase<"NEEDS_SERVER">)
  | (ErrorBase<"NOT_SIGNED_UP">)
  | (ErrorBase<"ALREADY_SIGNED_UP">)
  | (ErrorBase<"LOCKED">)
  | (ErrorBase<"INVALID_INPUT"> & { readonly field: string })
  | (ErrorBase<"USERNAME_TAKEN">)
  | (ErrorBase<"USERNAME_INVALID"> & { readonly reason: UsernameInvalidReason })
  | (ErrorBase<"USER_NOT_FOUND"> & { readonly username: string })
  | (ErrorBase<"CHAT_NOT_FOUND"> & { readonly chatId: ChatId })
  | (ErrorBase<"NOT_A_MEMBER"> & { readonly chatId: ChatId })
  /** The chat isn't `active` (broken, resyncing, left or removed). See `resyncChat`. */
  | (ErrorBase<"CHAT_BROKEN"> & { readonly chatId: ChatId; readonly state: ChatState })
  | (ErrorBase<"NO_KEY_PACKAGES"> & { readonly userId: UserId })
  /** The epoch kept moving and the core gave up after COMMIT_MAX_RETRIES. */
  | (ErrorBase<"STALE_EPOCH"> & { readonly chatId: ChatId })
  /** A contact's identity key changed. Review it on the safety-number screen. */
  | (ErrorBase<"KEY_CHANGED"> & { readonly userId: UserId; readonly username: string })
  | (ErrorBase<"DECRYPT_FAILED"> & {
      readonly chatId: ChatId | null;
      readonly reason: DecryptFailureReason;
    })
  /**
   * A device list, signature or KeyPackage failed validation. Fail closed.
   * Names the user it belongs to when there is one.
   */
  | (ErrorBase<"VERIFICATION_FAILED"> & {
      readonly userId: UserId | null;
      readonly username: string | null;
    })
  | (ErrorBase<"LINK_EXPIRED"> & { readonly linkId: LinkId | null })
  | (ErrorBase<"LINK_INVALID">)
  | (ErrorBase<"DEVICE_NOT_FOUND"> & { readonly deviceId: DeviceId })
  /** This device was revoked from another device. Local data is wiped. */
  | (ErrorBase<"DEVICE_REVOKED">)
  | (ErrorBase<"PAYLOAD_TOO_LARGE"> & { readonly limitBytes: number })
  | (ErrorBase<"RATE_LIMITED"> & { readonly retryAfterMs: number })
  /** The server refused this device's authentication after a fresh challenge. */
  | (ErrorBase<"AUTH_FAILED">)
  /** The server is reachable but overloaded or shutting down (HTTP 503). */
  | (ErrorBase<"UNAVAILABLE">)
  | (ErrorBase<"SERVER_UNREACHABLE">)
  | (ErrorBase<"UNSUPPORTED_SERVER_VERSION"> & { readonly serverVersion: number | null })
  | (ErrorBase<"INTERNAL">);

export type VaultErrorCode = VaultError["code"];

export const VAULT_ERROR_CODES = [
  "NEEDS_SERVER",
  "NOT_SIGNED_UP",
  "ALREADY_SIGNED_UP",
  "LOCKED",
  "INVALID_INPUT",
  "USERNAME_TAKEN",
  "USERNAME_INVALID",
  "USER_NOT_FOUND",
  "CHAT_NOT_FOUND",
  "NOT_A_MEMBER",
  "CHAT_BROKEN",
  "NO_KEY_PACKAGES",
  "STALE_EPOCH",
  "KEY_CHANGED",
  "DECRYPT_FAILED",
  "VERIFICATION_FAILED",
  "LINK_EXPIRED",
  "LINK_INVALID",
  "DEVICE_NOT_FOUND",
  "DEVICE_REVOKED",
  "PAYLOAD_TOO_LARGE",
  "RATE_LIMITED",
  "AUTH_FAILED",
  "UNAVAILABLE",
  "SERVER_UNREACHABLE",
  "UNSUPPORTED_SERVER_VERSION",
  "INTERNAL",
] as const satisfies readonly VaultErrorCode[];

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/**
 * Every Tauri command the UI may call. Each method rejects only with a
 * `VaultError`.
 */
export interface VaultApi {
  // Build info
  getVersionInfo(): Promise<VersionInfoDto>;

  // Session and onboarding
  getSessionState(): Promise<SessionState>;
  /** Asks the server (PROTOCOL.md §3.1). Rate-limited by the server. */
  checkUsername(username: string): Promise<UsernameAvailability>;
  /** Creates the identity key, MLS credential and KeyPackages on this device, then registers. */
  signUp(request: SignUpRequest): Promise<AccountDto>;

  /**
   * Lock. How unlock authenticates is a USER DECISION (THREAT_MODEL.md §8).
   * Until then, with the DB key in the OS keychain, `unlock` needs no user
   * secret: lock is a privacy curtain, not an access control.
   */
  lock(): Promise<LockState>;
  unlock(): Promise<LockState>;

  // Server configuration (allowed only before sign-up or linking)
  getServerConfig(): Promise<ServerConfigDto | null>;
  setServerConfig(request: SetServerConfigRequest): Promise<ServerConfigDto>;

  // Contacts
  listContacts(): Promise<readonly ContactDto[]>;
  lookupUser(request: LookupUserRequest): Promise<ContactDto>;

  // Chats and messages
  listChats(): Promise<readonly ChatSummaryDto[]>;
  openChat(request: OpenChatRequest): Promise<OpenChatResult>;
  listMessages(request: ListMessagesRequest): Promise<MessagePageDto>;
  /** Resolves with the message in status `sending`. Later updates arrive as `message_status` events. */
  sendMessage(request: SendMessageRequest): Promise<TextMessageDto>;
  markRead(request: MarkReadRequest): Promise<void>;
  createDirectChat(request: CreateDirectChatRequest): Promise<ChatSummaryDto>;
  createGroup(request: CreateGroupRequest): Promise<ChatSummaryDto>;
  /** Resolves once the repair has started. Progress arrives as `chat_updated` events. */
  resyncChat(request: ResyncChatRequest): Promise<ChatSummaryDto>;

  // Group membership
  getGroupInfo(request: GroupInfoRequest): Promise<GroupInfoDto>;
  addMembers(request: AddMembersRequest): Promise<GroupInfoDto>;
  removeMember(request: RemoveMemberRequest): Promise<GroupInfoDto>;
  leaveGroup(request: LeaveGroupRequest): Promise<ChatSummaryDto>;

  // Safety numbers
  getSafetyNumber(request: SafetyNumberRequest): Promise<SafetyNumberDto>;
  markVerified(request: MarkVerifiedRequest): Promise<SafetyNumberDto>;
  clearVerified(request: ClearVerifiedRequest): Promise<SafetyNumberDto>;
  acceptKeyChange(request: AcceptKeyChangeRequest): Promise<SafetyNumberDto>;

  // Device linking: existing device
  startDeviceLink(): Promise<DeviceLinkOfferDto>;
  copyDeviceLink(request: CopyDeviceLinkRequest): Promise<void>;
  confirmDeviceLink(request: ConfirmDeviceLinkRequest): Promise<DeviceLinkStatusDto>;
  // Device linking: new device (instead of signUp)
  joinDeviceLink(request: JoinDeviceLinkRequest): Promise<DeviceLinkStatusDto>;
  // Device linking: either side
  cancelDeviceLink(request: CancelDeviceLinkRequest): Promise<void>;

  // Devices
  listDevices(): Promise<readonly DeviceDto[]>;
  renameDevice(request: RenameDeviceRequest): Promise<readonly DeviceDto[]>;
  revokeDevice(request: RevokeDeviceRequest): Promise<readonly DeviceDto[]>;

  // Settings
  getSettings(): Promise<SettingsDto>;
  updateSettings(patch: SettingsPatch): Promise<SettingsDto>;

  // Sync
  getSyncState(): Promise<SyncState>;
}

export type VaultCommand = keyof VaultApi;

/** Tauri command name for each `VaultApi` method. */
export const VAULT_COMMANDS = {
  getVersionInfo: "get_version_info",
  getSessionState: "get_session_state",
  checkUsername: "check_username",
  signUp: "sign_up",
  lock: "lock",
  unlock: "unlock",
  getServerConfig: "get_server_config",
  setServerConfig: "set_server_config",
  listContacts: "list_contacts",
  lookupUser: "lookup_user",
  listChats: "list_chats",
  openChat: "open_chat",
  listMessages: "list_messages",
  sendMessage: "send_message",
  markRead: "mark_read",
  createDirectChat: "create_direct_chat",
  createGroup: "create_group",
  resyncChat: "resync_chat",
  getGroupInfo: "get_group_info",
  addMembers: "add_members",
  removeMember: "remove_member",
  leaveGroup: "leave_group",
  getSafetyNumber: "get_safety_number",
  markVerified: "mark_verified",
  clearVerified: "clear_verified",
  acceptKeyChange: "accept_key_change",
  startDeviceLink: "start_device_link",
  copyDeviceLink: "copy_device_link",
  confirmDeviceLink: "confirm_device_link",
  joinDeviceLink: "join_device_link",
  cancelDeviceLink: "cancel_device_link",
  listDevices: "list_devices",
  renameDevice: "rename_device",
  revokeDevice: "revoke_device",
  getSettings: "get_settings",
  updateSettings: "update_settings",
  getSyncState: "get_sync_state",
} as const satisfies { readonly [K in VaultCommand]: string };

export type VaultCommandName = (typeof VAULT_COMMANDS)[VaultCommand];

// ---------------------------------------------------------------------------
// Events (Rust -> UI)
// ---------------------------------------------------------------------------

export interface VaultEventMap {
  /** A new message, already decrypted and stored. */
  message_received: { readonly message: MessageDto; readonly chat: ChatSummaryDto };
  /** A delivery or read receipt, or a send failure, for a message this account sent. */
  message_status: {
    readonly chatId: ChatId;
    readonly messageId: MessageId;
    readonly status: OutgoingStatus;
  };
  /** A contact's identity key changed. Their verified state has been cleared. */
  key_changed: {
    readonly contact: ContactDto;
    readonly previous: VerificationState;
    readonly chatIds: readonly ChatId[];
  };
  sync_state: SyncState;
  /** A message was dropped because it failed to decrypt or validate (fail closed). */
  decryption_failed: {
    readonly chatId: ChatId | null;
    readonly reason: DecryptFailureReason;
    readonly at: TimestampMs;
  };
  /** Device linking moved to a new stage (either side). */
  device_link_status: DeviceLinkStatusDto;
  /** A new device was linked to this account. */
  device_linked: { readonly device: DeviceDto };
  /**
   * Membership, title or `state` of a chat changed (including this account
   * being removed, or leaving), or a chat was created by someone else.
   */
  chat_updated: { readonly chat: ChatSummaryDto };
  lock_state: { readonly state: LockState };
  /**
   * This device can no longer use its account. After `device_revoked` the core
   * has wiped local keys and the session state is `no_account`. After
   * `unsupported_server_version` the user must update the app.
   */
  session_invalidated: {
    readonly reason: "device_revoked" | "unsupported_server_version";
  };
}

export type VaultEventName = keyof VaultEventMap;

export type VaultEventPayload<E extends VaultEventName> = VaultEventMap[E];

export const VAULT_EVENT_NAMES = [
  "message_received",
  "message_status",
  "key_changed",
  "sync_state",
  "decryption_failed",
  "device_link_status",
  "device_linked",
  "chat_updated",
  "lock_state",
  "session_invalidated",
] as const satisfies readonly VaultEventName[];

/** Compile-time check that `VAULT_EVENT_NAMES` covers every event. */
export type MissingEventNames = Exclude<VaultEventName, (typeof VAULT_EVENT_NAMES)[number]>;
export const VAULT_EVENT_NAMES_COMPLETE: [MissingEventNames] extends [never] ? true : never =
  true;

/** Compile-time check that `VAULT_ERROR_CODES` covers every error. */
export type MissingErrorCodes = Exclude<VaultErrorCode, (typeof VAULT_ERROR_CODES)[number]>;
export const VAULT_ERROR_CODES_COMPLETE: [MissingErrorCodes] extends [never] ? true : never =
  true;

export type Unsubscribe = () => void;

/** Event subscription, implemented by the adapters next to `VaultApi`. */
export interface VaultEvents {
  on<E extends VaultEventName>(
    event: E,
    handler: (payload: VaultEventPayload<E>) => void,
  ): Promise<Unsubscribe>;
}
