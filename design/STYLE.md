# Vault Chat — quiet by design, explicit about trust

Phase 0.3 design specification. These are inert, synthetic-data wireframes, not a
working messenger or proof of encryption. Follow `AGENTS.md` and `docs/PLAN.md`.
Only `design/` is changed; Rust and the command contract remain Opus-owned.

## Visual language

A calm, compact desktop workspace: ink text, sea-glass green actions, neutral
surfaces, generous message spacing. No gradients, wallpaper, decorative shields,
or animation that makes security look stronger than it is. Hierarchy comes from
type, alignment and surface contrast. Amber means attention; red means blocked
or failed. Never use a lock icon alone to communicate security.

## Tokens and typography

`tokens.css` is the source of truth. Light uses `:root`; dark uses
`[data-theme="dark"]`. Theme changes must not change semantics or contrast roles.
Background is the workspace; surface is a panel; subtle is inset content.
Text/muted are readable foregrounds, border separates interactive controls,
accent/on-accent are actions, selected is selection, outgoing is a sent bubble.
Success, warning and danger each have a matching background. Focus is reserved
for keyboard focus, never selection. Scrim is only for modal backgrounds.

System fonts only: system-ui / Segoe UI; monospace for safety numbers and comparison
codes. No remote fonts, avatars, icon services, CDNs or telemetry. Body 16/24,
secondary 14/21, metadata 13/19.5, section titles 20/25, screen titles 28/35,
onboarding headline 40/50. Weights 400, 600, 700. Never shrink warnings to fit.

Spacing: 0, 4, 8, 12, 16, 20, 24, 32, 48, 64 px. Radius: 6 controls,
12 cards/bubbles, 20 feature panels, pill for statuses/avatars. Elevation:
none for layout, small for floating controls, dialog for modals. Borders, not
shadows alone, distinguish surfaces. Z-order: base 0, sticky 10, banner 20,
overlay 40, dialog 50, tooltip 60. Tooltips never cover security actions.

## Layout

At 1280 px: 304 px chat sidebar plus flexible conversation/content panel.
At 900 px (breakpoint 1000): collapse sidebar on detail screens; show a labeled
Chats back control. Chat-list screen retains its list plus empty detail panel.
Returning restores selected row, scroll and keyboard focus. Content max-width
760 px; form/dialog max-width 560 px. Group choices wrap. Header and encryption
status stay visible; message history scrolls independently; composer stays below
it. At short heights, panels scroll vertically without clipping actions. At 200%
zoom support single-column reflow, wrapping and vertical scrolling, not scaled
screenshots. Window dimensions refer to CSS content pixels, not OS decorations.

## Components

- **Chat row:** minimum 80 px, 40 px initial/avatar, name + time, single-line
  preview with ellipsis, unread count with accessible name. Selected row has a
  tinted surface, inset accent edge and programmatic selection. Unknown identity,
  changed key and offline states use text, not avatar colour. No hover-only actions.
- **Message:** incoming left/surface; outgoing right/green-tinted; max 75% of
  history width and 65 characters per line. Sender, timestamp and receipt remain
  distinct. Long text/URLs wrap. Sending, sent, delivered, read and failed have
  explicit labels; read is shown only when receipts are enabled. Failed sends
  retain draft and offer deliberate retry, never silently resubmit.
- **Composer:** labeled multiline text area, visible Send, minimum 44 px targets.
  Enter sends, Shift+Enter inserts a newline; expose this hint and a setting.
  Respect IME composition. Disabled while identity review or crypto failure
  blocks sending, with adjacent reason. No v1 attachment/voice affordance.
- **Dialogs:** title, description, explicit primary and cancel/back actions;
  initial focus on safe action for destructive operations. Trap focus only in
  actual modals, inert background, restore focus to trigger. Escape cancels normal
  dialogs. A security warning cannot be dismissed by Escape or clicking scrim.
- **Banners:** icon + heading + plain-language consequence + action. Offline is
  separate from encryption: encrypted does not mean delivered. Security banners
  stay until resolved; no auto-hide or toast-only warnings. Loading never shows a
  verified or encrypted state before the Rust core confirms it. Empty list offers
  New chat; errors offer retry without exposing transport payloads.

## Iconography and motion

Use a locally bundled consistent 20 px line icon set, 1.75–2 px stroke, 24 px box;
decorative icons are aria-hidden, icon-only buttons need accessible names and
tooltips. Lock + text for encryption, check + text for verified, warning triangle
+ text for changed key, error + text for failed decryption. Wireframes use text
and initials rather than pretending a glyph is a production asset.

Hover/focus transitions 120 ms; panel transitions 180 ms; maximum 240 ms using
standard easing. No bouncing messages, pulsing security indicators, looping
decoration or delayed warning presentation. Reduced motion sets durations to 0
and disables smooth scroll and animated transforms; state changes remain immediate.

## Accessibility contract

Meet WCAG AA: normal text >=4.5:1, large text >=3:1, essential boundaries,
icons and focus indicators >=3:1 against adjacent surfaces in both themes.
Use semantic headings/landmarks, native controls and visible labels. Tokens pair
semantic foregrounds with their matching background; never lower text opacity.
Focus: 3 px focus-colour outline with 3 px offset, never remove it. Targets >=44 px.
No state conveyed by colour alone; no drag-only, hover-only or pointer-only task.

Tab order: navigation, chat search/list, conversation header/security, history,
composer, Send. Use ordinary links/buttons in list unless implementing the full
ARIA listbox pattern with arrows/Home/End and selection announcements. Ctrl+N
may open new chat, Ctrl+F focuses chat search; do not intercept OS/browser reserved
shortcuts. Escape returns from nonmodal detail views without clearing warnings.
Announce new message summaries politely without stealing focus or reading private
message text automatically; assertive announcements only for blocking security
changes. History is a labeled log; do not announce the entire backlog on mount.
Warnings do not repeatedly announce on rerender. Respect text scaling and forced
colours. Verify keyboard, screen reader and zoom in the implemented UI separately.

## Security UX — required state machine

1. **Encryption is always visible:** app shell says “End-to-end encrypted chats”;
   active chat says “End-to-end encrypted”. Before readiness show “Encryption not
   ready · sending unavailable”. Onboarding says “Encryption starts on this device”,
   not that an uncreated session is encrypted. Do not conflate TLS, identity
   verification and MLS encryption. Group encryption does not imply every member
   is verified. Show member verification individually in group info.
2. **Unverified:** “Identity not verified · Compare safety number”. Encryption
   remains in force, but identity is not independently confirmed. Normal unverified
   first contact is not a red error and must never become verified from chatting.
3. **Verified:** check + “Safety number verified on this device”. Only after an
   explicit successful out-of-band comparison. Local-only state, not a server
   endorsement. Never auto-verify a group because one member is verified.
4. **Key changed:** red persistent chat-row state, prominent warning panel and
   disabled send. Name the contact, say “Previously verified; identity changed”,
   explain that a reinstall/new device or impersonation may be responsible.
   The prior verification is invalid, not silently reset to ordinary unverified.
   No close, Ignore, Continue anyway or automatic timeout. “Review safety number”
   opens comparison; “Back to chats” leaves the warning unresolved and visible.
   Escape/background click cannot clear it. Survive restart and repeated events.
   Resolve only after explicit comparison of the new identity and core-confirmed
   verification; UI never locally manufactures success or bypasses a core block.
5. **Safety number:** fixed grouped digits plus a clearly labeled QR placeholder
   in the design, never a plausible scannable fake. Real digits/QR representation
   must be supplied through the approved Rust-owned contract: UI must not derive
   fingerprints, read private keys or process ciphertext. Compare in person or
   through another trusted channel; mismatch keeps sending blocked after change.
6. **Decryption failure:** replace the dropped message with a non-content error
   marker: “Message could not be decrypted. It was not displayed.” Include time,
   optional safe reference id and “Review chat security”. Never show ciphertext,
   guessed plaintext, raw crypto exception, or a switch to unencrypted messaging.
   Epoch/verification failure also fails closed. No automatic insecure retry.
7. **Device linking:** request starts on new device; existing trusted device scans
   its QR, compares the short code on both devices, explicitly approves. State
   expires/cancels cleanly and a mismatch denies linking. No secret-key export,
   recovery link, server approval or promise of old-history transfer. New device
   access starts only after the core confirms membership; show revocation in settings.
8. **Honesty:** onboarding/settings disclose server-visible usernames, device/group
   membership, timing, sizes and IPs; endpoint compromise is not protected. No
   account recovery by server, no plaintext diagnostics, and no notification
   preview by default. Linking and verification screens are design proposals to
   reconcile with Opus's contract, not authority to change it.

## Wireframe inventory and review

Each HTML is self-contained (inline CSS, system fonts, synthetic data, no external
resources or scripts). At system light/dark appearance it selects the matching
theme using `prefers-color-scheme`; production tokens use the explicit attribute.
Open locally and change browser colour-scheme emulation and viewport width.
Controls are illustrative, not functioning account/security actions.

| File in `wireframes/` | Screen and representative state |
| --- | --- |
| `onboarding.html` | Configured server, username, device identity, privacy disclosure |
| `chat-list.html` | Search, unread, key-change row, offline and empty selection |
| `chat-view.html` | Unverified contact, encrypted text, receipts, failed decryption, composer |
| `new-chat.html` | Exact username lookup and unverified contact |
| `new-group.html` | Group name, explicit member selection, encrypted-group explanation |
| `group-info.html` | Membership, per-contact verification and devices, leave action |
| `safety-number.html` | Illustrative digits, QR placeholder, unverified/verified explanation |
| `safety-number-jordan.html` | Changed-identity comparison substate for Jordan; sending stays blocked |
| `key-change.html` | Blocking warning, former verification, review/back only |
| `device-linking.html` | New/trusted device roles, QR placeholder, comparison and approval |
| `settings.html` | Appearance, notifications, receipts, server, devices, privacy |

`build-wireframes.cjs` regenerates the inline, standalone HTML from these design
templates and `tokens.css` with Node; it adds no dependencies. Browser evidence
and exact verification results belong in `VALIDATION.md` and `screenshots/`.
Full repository checks cannot run until the parallel scaffold supplies
`scripts/check.ps1`; design rendering is not an application or cryptographic test.
