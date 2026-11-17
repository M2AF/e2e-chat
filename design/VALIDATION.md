# Design verification — 2026-11-17

## Delivered

- `STYLE.md`: visual system, component/accessibility rules, security state machine
  and the complete screen inventory.
- `tokens.css`: light/dark semantic colours, type, spacing, radius, shadows,
  z-index, durations/easing and reduced-motion overrides.
- Eleven standalone HTML files: ten screens (new chat and new group separate),
  plus Jordan's changed-identity safety-number substate.
- Forty-four full-page Chromium PNGs in `screenshots/`; raw results in
  `browser-results.json`.

## Executed and passed

```powershell
node design/build-wireframes.cjs
$env:PLAYWRIGHT_CORE_PATH = '<existing playwright-core directory>'
node design/verify-wireframes.cjs
git diff --check
```

The local verification reused an installed Playwright Core at
`C:/Users/balla/Desktop/ChainLens/Magic Money Wallet/node_modules/playwright-core`.
No dependencies were installed or changed. Verification scripts stay in `design/`.

All eleven HTML pages were opened as local files in headless Chromium at both
1280×1000 and 900×1000 CSS pixels, in both light and dark colour-scheme emulation.
Each case captured a full-page screenshot after moving keyboard focus to the first
interactive control. Checks passed for visible heading, actual theme colours,
no horizontal page overflow, valid local navigation targets, zero page/console
errors, and zero external requests. Detail-screen sidebars collapse at 900 px and
the Chats return control appears. The list screen retains the list at both widths.
Key-change screen checks confirm visible alert, disabled Send, correct Jordan
comparison target, and no dismissal by Escape. These are static-state checks,
not tests of persistence or security enforcement in the eventual app.

Thirty-eight token-pair contrast checks passed: text/semantic pairs >=4.5:1 and
border/focus against workspace/surface/subtle >=3:1 across both themes. This is
not an exhaustive WCAG audit or a screen-reader test.

## Visual inspection

Opened full-size PNGs representing every screen and the Jordan substate:

- Light 1280: chat view and Alex safety number.
- Dark 1280: new chat and settings.
- Light 900: chat list, new group and device linking.
- Dark 900: onboarding, group info, key-change warning and Jordan safety number.

Checked typography, readable warning text, spacing, alignment, wrapping, QR
placeholder labeling, disabled states, focus rings, conversation/composer layout,
theme distinction and sidebar collapse. Corrected placeholder contrast, return
target sizing and illustrative group identity actions; regenerated every HTML and
reran all 44 browser cases. Long settings/comparison screens scroll vertically.
PNG screenshots show focus intentionally; this is not a stuck selection border.

## Boundaries and remaining gates

- Only `design/` was created/modified. No application, contract, Rust, dependency,
  root handoff or lease file was written.
- Read the main board, scoped leases and latest journal entries. Existing scoped
  lease `sol-5ed181-2` assigns this checkout and `design/` to Codex; Opus owns the
  disjoint scaffold checkout. Root handoff updates are deliberately left to the
  orchestrator because this task permits writes only under `design/`.
- `scripts/check.ps1` does not exist in this isolated foundation checkout;
  repository-wide fmt/clippy/tests/typecheck/lint could not be run. This design
  validation does not claim that gate passed.
- All account creation, send, verification, revoke and approve buttons are inert
  illustrations. QR blocks/digits are labeled placeholders. No crypto, real
  account, message, key, ciphertext, network relay or device linking was tested.
- Native Tauri, real keyboard workflows, screen readers, 200% zoom, forced
  colours and restart-persistent warnings require implementation-stage checks.
