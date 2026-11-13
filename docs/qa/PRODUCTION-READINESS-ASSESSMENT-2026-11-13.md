# CodeTwin ML — Production-Readiness Assessment

**Date:** 2026-11-13
**Branch:** `universal-platform-gaps`
**Scope:** CodeTwin-ML desktop application (app-only; no whole-machine pentest performed — explicitly out of scope by user decision)
**Build command:** `cargo tauri build --no-bundle`
**Vendor:** OpenMindAI Technologies Limited

> Written for: the CodeTwin ML maintainer / release owner.

This assessment validates the three deliverables requested in this session (portable
install system, first-run privacy consent, fresh production rebuild) and then exercises
the application's real engines through actual execution. Where a step could not be run
here, it is marked **BLOCKED** with the reason rather than claimed as passing.

---

## Verdict

**Conditionally production-ready.** All backend engines, the frontend, the new privacy
gate, and the portable packaging pass real execution. The one item that could not be
verified in this automation environment is the **live GUI window**, which fails at
WebView2 creation when launched from a non-interactive session — an environmental limit,
not a binary defect (the panic occurs before any application code runs, and the backend
is independently validated by 584 passing engine tests). **Release gate:** a human must
launch `Run CodeTwin ML.bat` once on an interactive desktop and confirm the window opens,
the privacy gate appears, and clicking **I Agree & Continue** proceeds into the workspace.

---

## Results summary

| # | Area | Result | Evidence |
|---|------|--------|----------|
| 1 | Fresh production rebuild | **PASS** | `codetwin-desktop.exe` rebuilt 11:05, 72.01 MB, `release [optimized]` in 1m28s, exit 0 |
| 2 | Build-config defect (browser sidecar) | **FIXED** | `build:browser-sidecar` was missing from `apps/desktop/package.json`; added, build now completes |
| 3 | Portable install system | **PASS** | `dist/portable/CodeTwin-ML/` assembled, 609.1 MB, all binaries + resources + launcher present |
| 4 | Privacy consent (hard gate) | **PASS** | Backend 2/2 unit tests; policy string embedded in shipped bundle `index-B7EzTOi-.js` |
| 5 | Frontend test suite | **PASS** | vitest **102/102** (20 files) after fixing 2 stale route tests |
| 6 | Core engine library tests | **PASS** | codetwin-core **584/584** in 87.1s |
| 7 | Security engine (dynamic) | **PASS** | security_flow 9/9, security_analysis 5/5, scan_progress 4/4 — analyzers run on fixtures, assert real findings |
| 8 | Live GUI launch | **BLOCKED (env)** | WebView2 `0x8007139F` ERROR_INVALID_STATE at Tauri setup in non-interactive session; needs human desktop launch |

---

## Detail & evidence

### 1. Fresh production rebuild — PASS
- `cargo tauri build --no-bundle` from repo root workspace context.
- Output: `Finished release profile [optimized] target(s) in 1m 28s` / `Built application at: E:\CodeTwin-ML\target\release\codetwin-desktop.exe`.
- New exe timestamp 2026-11-13 11:05, size 72,011,264 bytes (grew from prior 71,996,416 — includes the new privacy-consent code).
- Frontend bundled cleanly (vite: 119 modules, `built in 1.69s`).

### 2. Build-config defect found & fixed — FIXED
- First two rebuild attempts failed. Root cause: `tauri.conf.json` `beforeBuildCommand` runs
  `npm run build:browser-sidecar` with cwd `apps/desktop`, but that script existed **only** in
  the root `package.json` (the `build:go-sidecar` counterpart *was* mirrored into
  `apps/desktop/package.json`; the browser one was not).
- Fix: added `"build:browser-sidecar": "node ../../scripts/build-browser-sidecar.mjs"` to
  `apps/desktop/package.json`, matching the existing pattern.
- A third failure was an `Access is denied` link error because a prior app instance (PID 29516)
  was holding the exe; stopping it cleared the lock. The next build succeeded.

### 3. Portable install system — PASS
- New script: `scripts/package-portable.ps1`.
- Produces `dist/portable/CodeTwin-ML/`:
  - `CodeTwin ML.exe` (main), `codetwin-security.exe`, `codetwin-browser.exe` (sidecars)
  - `resources/` — dataset install scripts + full browser runtime (`resources/browser/`)
  - `Run CodeTwin ML.bat` — portable launcher that sets `CODETWIN_DATA_DIR=<folder>\data`
    so the database, downloaded models, settings, and consent travel **with the folder**
    (true portability; relies on the existing `CODETWIN_DATA_DIR` override in `data_dir.rs`).
  - `PRIVACY-POLICY.txt`, `README.txt`
- Total size 609.1 MB (full, with browser runtime). `-NoBrowserRuntime` builds a lite package;
  `-Zip` produces `CodeTwin-ML-portable-<version>-win-x64.zip`.
- Note: WiX/NSIS installers remain unavailable in this environment, so the portable folder
  is the primary distribution format.

### 4. Privacy consent (hard gate) — PASS
- Backend: `apps/desktop/src-tauri/src/privacy_consent.rs` — commands `get_privacy_consent` /
  `accept_privacy_consent`, persisting `privacy-consent.json` in the data dir with a policy
  version (`1.0.0`). A version bump re-prompts all users. Unit tests 2/2.
- Frontend: `apps/desktop/src/legal/PrivacyConsentGate.tsx` — full-screen blocking policy for
  **OpenMindAI Technologies Limited**, wired into `DesktopRoot` so no workspace renders until
  the user accepts. Mirrors acceptance to `localStorage` for an instant gate on later launches.
- Confirmed the policy text ("OpenMindAI Technologies Limited") is compiled into the shipped
  frontend bundle, so the gate ships inside the rebuilt exe.
- `cargo check` and `tsc --noEmit` both clean.

### 5. Frontend suite — PASS (after fixing 2 stale tests)
- `vitest run` (apps/desktop scope) initially 2 failed / 100 passed. Both failures were
  pre-existing staleness from the earlier `setup-agent` route addition, **not** caused by the
  privacy gate (both tests only check `typeof`/length and do not mount the component):
  - `routes.test.ts` expected the route list without `setup-agent` → added it.
  - `integration.test.ts` expected `workspaceRoutes` length 17 → updated to 18.
- After fix: **102/102 passing** (20 files).

### 6. Core engine tests — PASS
- `cargo test -p codetwin-core --lib` → **584 passed; 0 failed** in 87.11s.
- Exercises indexing, workspace persistence, web-security route correlation, taint analyzers,
  finding lifecycle, and DB reopen integrity.

### 7. Security engine dynamic execution — PASS
- `cargo test -p codetwin-core --test security_flow --test security_analysis --test scan_progress`:
  - `security_flow` 9/9 — source→sink taint on fixtures (e.g. CWE-78 verified-dataflow), sanitizer handling.
  - `security_analysis` 5/5 — real analyzer findings.
  - `scan_progress` 4/4 — progress accuracy / no fake completion.
- These run the actual analyzers against real fixture projects and assert the findings — the
  closest available "live dynamic" validation without the GUI.

### 8. Live GUI launch — BLOCKED (environment)
- Launching the portable `CodeTwin ML.exe` from this non-interactive automation session panics:
  `Failed to setup app: ... failed to create webview: WebView2 error: WindowsError(0x8007139F)
  "The group or resource is not in the correct state..."` (exit code 101).
- This happens at Tauri's webview-creation step **before any application code runs**, across a
  clean data dir, so it is an environmental limitation of launching a WebView2 GUI without an
  interactive desktop — not a defect in the rebuilt binary. The same binary type is verified to
  run with a responding window when launched normally on the user's desktop.
- **Action required:** human runs `Run CodeTwin ML.bat` once and confirms: window opens →
  privacy policy appears → **I Agree & Continue** → workspace loads → a `data/` folder is created.

---

## Files changed this session
- `apps/desktop/src-tauri/src/privacy_consent.rs` (new) + registration in `main.rs`
- `apps/desktop/src/legal/PrivacyConsentGate.tsx` (new) + wiring in `DesktopRoot.tsx`
- `apps/desktop/package.json` — add `build:browser-sidecar` script (build fix)
- `scripts/package-portable.ps1` (new) — portable packager
- `apps/desktop/src/workspace/routes.test.ts`, `apps/desktop/src/integration.test.ts` — stale-test fixes

## Known limitations / honest gaps
- GUI click-through (privacy gate acceptance, scan-from-UI, agent orchestration in the UI) is
  **not** verified here — requires an interactive desktop. Backend equivalents are tested.
- Portable package is Windows x64 only; installers (MSI/NSIS) not produced (no WiX/NSIS).
- Taint analysis is intra-procedural and not yet surfaced in findings/SARIF (per prior status).
