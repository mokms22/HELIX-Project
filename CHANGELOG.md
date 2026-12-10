# Changelog

All notable changes to the HELIX V12 release are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release labels
follow the project's version naming.

## [12.1] — 2026-05-12

### Added

- `AdaptiveKalmanFilter` with three adaptation axes:
  - Confidence-driven measurement noise (`R`).
  - Sage–Husa innovation-based process noise (`Q`).
  - Physiological transition boost based on innovation standard deviation.
- Phase-switched control in `ControlProcess._smooth_drowsiness_score()`:
  - Phase 1: conservative `ScalarKalmanFilter` before calibration.
  - Phase 2: adaptive filter after the confidence-based calibration gate.
  - Smooth handoff via `_sync_from()`.
- Kalman phase and phase-switch frame in runtime statistics.

### Changed

- Post-calibration smoothing now tracks rapid fatigue onset without the fixed high measurement-noise
  penalty used before calibration.

## [12.0] — 2026-05-11

### Added

- MPEG-inspired idle-skip inside `DetectionEngine`:
  - Near-static frames skip MediaPipe and reuse cached metrics.
  - Safety cap forces full processing after a configurable number of skips.
  - Frame-shape guard invalidates stale reference frames.
- Reflex-closure suppression for sneeze/cough-like patterns, with cooldown, to reduce false
  emergency alerts.
- Online adaptation of the MAR baseline in addition to the existing EAR baseline.

### Fixed

- `tilt_history` capacity increased from 10 to 30 frames so the gate has enough samples.

## [12.1-clean] — 2026-12-10

This is a packaging and quality pass over the V12 release. No detection behaviour was changed.
Both V12.0 and V12.1 are included; V12.1 is the recommended file.

### Fixed

- **Critical:** restored the missing `class OutputProcess:` declaration in both V12 source files and
  in the archived V11.12 build. In the original files the `__init__` and `run` methods of
  `OutputProcess` were parsed as redefinitions inside `ControlProcess`, leaving `OutputProcess`
  undefined and causing a startup `NameError`.
- Removed embedded Telegram bot token and personal chat ID from both V12 files and from the legacy
  archive. Telegram now requires `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` from the environment.
- Added `models/` to the face-landmark model search candidates and corrected the offline
  instructions in the error message.
- Removed dead assignments, unused imports, and unreachable blocks of unused proxy-metric variables.
- Fixed f-strings without placeholders and unused overlay allocations.

### Added

- English README, MIT license, security policy, changelog, and architecture notes.
- Sanitized legacy archive: V11.12, V10.6, V5.2, and V4, plus `docs/DOWNGRADE.md`.
- `requirements.txt`, `requirements-dev.txt`, sample configuration, and environment template.
- Static test suite and GitHub Actions CI (Python 3.10/3.11/3.12).
- Model attribution note and `.gitignore` coverage for all runtime artifacts.

### Security

- Telegram defaults to disabled unless both credentials are supplied.
- Documented that earlier builds contained a hardcoded token; users should revoke and rotate it.

## Earlier history

Representative V10/V11 builds are included under `legacy/` for downgrade and reproducibility.
Their development history is documented in the header comments of the source files and is not
repeated here. Intermediate snapshots and conflict copies from the original workspace are not part
of the release.
