# Changelog

All notable changes to this HELIX release are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [V11.12]

### Added

- Security modules: MQTT secure client (TLS/mTLS), sensor physics checks, liveness
  detector, `SecureControlGateway` token-authentication helper, and an ISO/SAE 21434 clause-based
  audit logger (informational only). The shipped apps construct `SecureControlGateway`; normal
  commands are not currently routed through `verify_and_execute()`.
- `engines/StateSpaceKalman.py`: 2-state linear state-space Kalman filter (`A/B/C/D`, `Q/R`,
  MIMO measurements, optional control input, Joseph-form update). The Control layer uses a
  2-state constant-velocity model `[drowsiness_score, drowsiness_velocity]` with live `dt`;
  `kalman_filter_type = "scalar"` restores the legacy 1-D smoother. V11.12 and V10.6 share the
  engine; each application keeps its existing alarm/recovery pipeline.
- Forensic modules: encrypted audit trail (AES-256-GCM), tamper-evident chain (black box),
  behavioural profiler, DB integrity hash snapshots.
- `engines/FuzzyDrowsinessClassifier.py`: Mamdani-style Fuzzy Logic classifier that combines
  EAR, MAR, head tilt, and lighting into an alarm stage 0–5, with tests in `tests/test_fuzzy.py`.
- `docs/PRIVACY.md`: data handling, local storage, optional external transmission, local-only
  configuration, consent, retention, and release-specific privacy limits.
- Fuzzy Logic is **wired into `ControlProcess`**: its level is fused into the weighted score
  (`max()` only), and a stage sustained for `fuzzy_confirm_seconds` feeds a one-stage-at-a-time
  fast escalation path (capped at stage 3; stages 4–5 remain temporal). A `fuzzy_hold_seconds`
  grace window prevents start/stop flapping on brief EAR dropouts. Kalman, hysteresis, frame
  counters, and recovery remain the safety layer.
- Fuzzy stage/level/confidence are stored on `DetectionMetrics` and shown in the HUD.
- 468-point **Face Mesh** overlay drawn from the existing detection landmarks (no second
  inference pass), with eyes, brows, nose, mouth, and face-oval contours.
- **Voice-only alerts**: native OS voices (SAPI5 / macOS `say` / Speech Dispatcher) replace the
  synthetic beeps and sirens.
- `OutputProcess` class declaration restored (the original file had the same missing-class
  defect in the original file).

### Changed

- Default performance profile is now fixed **maximum performance / real time** (`high_end`:
  640 px, 60 fps, full thread pool). Adaptive downgrade is disabled by default and remains
  opt-in.
- The camera layer requests **MJPG** and the highest FPS the device exposes
  (`camera_fourcc`, default `"MJPG"`).
- The sensor/liveness trust gate is **monitor-only by default**
  (`security_blocking_enabled = false`): findings are logged but never block the feed or alarms.
- Native thread caps (`OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`, `MKL_NUM_THREADS`,
  `NUMEXPR_NUM_THREADS`) and the Telegram executor worker cap were removed.

### Security

- Embedded Telegram bot token and personal chat ID removed from both full applications.
  Telegram is opt-in via `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.

## [V10.6]

### Added

- Last V10 full application, including MPEG-inspired idle-skip and reflex-closure suppression.
- Windows-only `winsound` import guarded so the file starts on Linux/macOS.

## [V5.2] / [V4]

### Added

- Standalone detection engines (`HELIX_Detection_Engine_V5_2.py`, `HELIX_Detection_Engine_V4.py`)
  for offline video analysis and import by other scripts.

## Packaging pass

### Fixed

- **Critical:** restored the missing `class OutputProcess:` declaration in V11.12. In the
  original file the `OutputProcess` methods were attached to `ControlProcess`, causing a startup
  `NameError`.
- Removed embedded Telegram credentials and personal chat IDs from the full applications.
- Added `models/` to the model search path for the full applications.
- Guarded the `winsound` import in V10.6 for non-Windows platforms.
- Removed dead assignments and unreachable blocks in the archived engines.

### Added

- English README, Apache 2.0 license, security policy, architecture notes.
- `requirements.txt`, `requirements-dev.txt`, sample configuration, and environment template.
- Static test suite and GitHub Actions CI (Python 3.10/3.11/3.12).
- Model attribution note and `.gitignore` coverage for all runtime artifacts.
