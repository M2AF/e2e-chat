/**
 * Vault Chat: the UI <-> Tauri command contract.
 *
 * Only Opus changes this file (AGENTS.md, "Layout and ownership").
 * Wire-level behaviour lives in docs/PROTOCOL.md. Undecided points are
 * listed there under "Open questions" and are not modelled here.
 *
 * Rules this contract upholds:
 *  - The UI never receives keys, KeyPackages or ciphertext (AGENTS.md rule 5).
 *    DTOs carry plaintext only so it can be displayed. One narrow exception:
 *    the device-link QR image and `vaultlink:` text carry a single-use link
 *    secret (THREAT_MODEL.md, "Open questions").
 *  - Every command returns a Promise that rejects with a `VaultError`, and
 *    only with a `VaultError`.
 *  - Failures fail closed (rule 9). An undecryptable message is never handed
 *    to the UI. A `decryption_failed` event is emitted instead.
 *
 * Types and constant name lists only. Adapters (mock.ts, tauri.ts) implement
 * `VaultApi`.
 */

/** Bumped whenever this contract changes in a way that breaks adapters. */
export const CONTRACT_VERSION = 1 as const;

// ---------------------------------------------------------------------------
// Primitive aliases
// ---------------------------------------------------------------------------

/** Lowercase hyphenated UUIDv4 of a user account. */
export type UserId = string;
/** Lowercase hyphenated UUIDv4 of one device (one MLS leaf). */
export type DeviceId = string;
/** Local id of a chat (1:1 or group). Maps to one MLS group. */
export type ChatId = string;
/** Id of a message, the same on every member's device. */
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
  readonly deviceLabel: string;
}

export type SessionState =
  /** No server configured yet. */
  | { readonly status: "needs_server" }
  /** Server configured, no account on this device: show sign-up or link. */
  | { readonly status: "no_account"; readonly server: ServerConfigDto }
  /** Account exists but the local store is locked. */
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
  /** Wire version the server reported, or null if it hasn't been reached yet. */
  readonly protocolVersion: number | null;
}

export interface SetServerConfigRequest {
  readonly url: string;
}

// ---------------------------------------------------------------------------
// Contacts and verification
// ---------------------------------------------------------------------------

/**
 * - `unverified`: identity key pinned on first use, safety number not compared.
 * - `verified`: the user marked the current safety number as verified.
 * - `key_changed`: the identity key differs from the pinned one. Any
 *   previous verification has been cleared (AGENTS.md rule 8).
 */
export type VerificationState = "unverified" | "verified" | "key_changed";

export interface ContactDto {
  readonly userId: UserId;
  readonly username: string;
  readonly verification: VerificationState;
}

export interface LookupUserRequest {
  readonly username: string;
}

export interface SafetyNumberDto {
  readonly userId: UserId;
  readonly username: string;
  /** 60 decimal digits, no separators. */
  readonly digits: string;
  /** The same digits split into 12 groups of 5, for display. */
  readonly groups: readonly string[];
  /**
   * QR code rendered by the Rust side as a standalone SVG document. It
   * encodes only hashes of public identity keys (PROTOCOL.md §10.1).
   */
  readonly qrSvg: string;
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
   * command rejects with `KEY_CHANGED` and nothing is marked.
   */
  readonly digits: string;
}

export interface ClearVerifiedRequest {
  readonly userId: UserId;
}

// ---------------------------------------------------------------------------
// Chats and messages
// ---------------------------------------------------------------------------

export type ChatKind = "direct" | "group";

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
  /** True while any member's identity key change is unreviewed. */
  readonly hasKeyChange: boolean;
}

/**
 * Status of a message this device sent.
 * - `sending`: queued locally or in flight.
 * - `sent`: the server accepted it (HTTP 202).
 * - `delivered` / `read`: encrypted receipts came back (PROTOCOL.md §6.1).
 *   How group receipts are aggregated is OQ-16.
 * - `failed`: not sent. Nothing was ever sent unencrypted.
 */
export type OutgoingStatus = "sending" | "sent" | "delivered" | "read" | "failed";

export interface MessageSenderDto {
  readonly userId: UserId;
  readonly username: string;
  readonly fromSelf: boolean;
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
  | { readonly kind: "key_changed"; readonly contact: ContactDto }
  | { readonly kind: "decryption_failed"; readonly reason: DecryptFailureReason };

export interface SystemMessageDto {
  readonly type: "system";
  readonly messageId: MessageId;
  readonly chatId: ChatId;
  readonly event: SystemEventDto;
  readonly at: TimestampMs;
}

export type MessageDto = TextMessageDto | SystemMessageDto;

export interface MessagePageDto {
  /** Oldest first. */
  readonly messages: readonly MessageDto[];
  /** Pass as `before` to load older messages, or null if this is the start of the chat. */
  readonly nextBefore: MessageId | null;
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
  readonly before: MessageId;
  readonly limit: number;
}

export interface SendMessageRequest {
  readonly chatId: ChatId;
  /** UTF-8 text, at most MAX_TEXT_BYTES (PROTOCOL.md §12). */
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

// ---------------------------------------------------------------------------
// Group membership
// ---------------------------------------------------------------------------

export interface GroupMemberDto {
  readonly contact: ContactDto;
  readonly isSelf: boolean;
  /** How many devices (MLS leaves) this member has in the group. */
  readonly deviceCount: number;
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

export interface RemoveMemberRequest {
  readonly chatId: ChatId;
  readonly userId: UserId;
}

// ---------------------------------------------------------------------------
// Devices and device linking
// ---------------------------------------------------------------------------

export interface DeviceDto {
  readonly deviceId: DeviceId;
  /** Local label. How labels sync between devices is OQ-7. */
  readonly label: string | null;
  readonly isCurrent: boolean;
  readonly addedAt: TimestampMs;
}

export interface RevokeDeviceRequest {
  readonly deviceId: DeviceId;
}

/** On the existing device: what to show the new device. */
export interface DeviceLinkOfferDto {
  readonly linkId: LinkId;
  /** QR code of the `vaultlink:` URI, rendered by the Rust side as SVG. */
  readonly qrSvg: string;
  /** The same URI as text, for pasting when there's no camera (OQ-13). */
  readonly linkUri: string;
  readonly expiresAt: TimestampMs;
}

/** On the new device. */
export interface JoinDeviceLinkRequest {
  /** The `vaultlink:` URI, scanned or pasted. */
  readonly linkUri: string;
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
  /** LINK_CODE_DIGITS decimal digits. Set only at stage `compare_code`. */
  readonly code: string | null;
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
  | { readonly status: "up_to_date"; readonly at: TimestampMs };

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
  /** Safe English text for display or logs. Never contains secrets. */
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
  | (ErrorBase<"NO_KEY_PACKAGES"> & { readonly userId: UserId })
  /** The epoch kept moving and the core gave up after COMMIT_MAX_RETRIES. */
  | (ErrorBase<"STALE_EPOCH"> & { readonly chatId: ChatId })
  /** A contact's identity key changed. Review it on the safety-number screen. */
  | (ErrorBase<"KEY_CHANGED"> & { readonly userId: UserId; readonly username: string })
  | (ErrorBase<"DECRYPT_FAILED"> & {
      readonly chatId: ChatId | null;
      readonly reason: DecryptFailureReason;
    })
  /** A device list, signature or KeyPackage failed validation. Fail closed. */
  | (ErrorBase<"VERIFICATION_FAILED">)
  | (ErrorBase<"LINK_EXPIRED"> & { readonly linkId: LinkId | null })
  | (ErrorBase<"LINK_INVALID">)
  | (ErrorBase<"DEVICE_NOT_FOUND"> & { readonly deviceId: DeviceId })
  /** This device was revoked from another device. Local data is wiped. */
  | (ErrorBase<"DEVICE_REVOKED">)
  | (ErrorBase<"PAYLOAD_TOO_LARGE"> & { readonly limitBytes: number })
  | (ErrorBase<"RATE_LIMITED"> & { readonly retryAfterMs: number })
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
  // Session and onboarding
  getSessionState(): Promise<SessionState>;
  checkUsername(username: string): Promise<UsernameAvailability>;
  /** Creates the identity key, MLS credential and KeyPackages on this device, then registers. */
  signUp(request: SignUpRequest): Promise<AccountDto>;

  // Lock (how unlock authenticates is an open question in THREAT_MODEL.md §8)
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

  // Group membership
  getGroupInfo(request: GroupInfoRequest): Promise<GroupInfoDto>;
  addMembers(request: AddMembersRequest): Promise<GroupInfoDto>;
  removeMember(request: RemoveMemberRequest): Promise<GroupInfoDto>;

  // Safety numbers
  getSafetyNumber(request: SafetyNumberRequest): Promise<SafetyNumberDto>;
  markVerified(request: MarkVerifiedRequest): Promise<SafetyNumberDto>;
  clearVerified(request: ClearVerifiedRequest): Promise<SafetyNumberDto>;

  // Device linking: existing device
  startDeviceLink(): Promise<DeviceLinkOfferDto>;
  confirmDeviceLink(request: ConfirmDeviceLinkRequest): Promise<DeviceLinkStatusDto>;
  // Device linking: new device (instead of signUp)
  joinDeviceLink(request: JoinDeviceLinkRequest): Promise<DeviceLinkStatusDto>;
  // Device linking: either side
  cancelDeviceLink(request: CancelDeviceLinkRequest): Promise<void>;

  // Devices
  listDevices(): Promise<readonly DeviceDto[]>;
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
  getGroupInfo: "get_group_info",
  addMembers: "add_members",
  removeMember: "remove_member",
  getSafetyNumber: "get_safety_number",
  markVerified: "mark_verified",
  clearVerified: "clear_verified",
  startDeviceLink: "start_device_link",
  confirmDeviceLink: "confirm_device_link",
  joinDeviceLink: "join_device_link",
  cancelDeviceLink: "cancel_device_link",
  listDevices: "list_devices",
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
  /** Membership or title of a chat changed, or a chat was created by someone else. */
  chat_updated: { readonly chat: ChatSummaryDto };
  lock_state: { readonly state: LockState };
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
