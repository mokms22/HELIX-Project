# HELIX Project

**Real-time driver fatigue monitoring with DSP, multi-process safety pipeline, and an offline face-landmark model.**

![Python](https://img.shields.io/badge/python-3.10--3.12-blue)
![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

> **Research prototype — not a medical device and not a certified automotive safety system.**
> HELIX is intended for research, teaching, and controlled experiments. Never use it as the
> only mechanism for detecting driver impairment or for triggering real-world emergency actions.

---

## Release contents

| Path | Version | Status | Notes |
|---|---|---|---|
| `HELIX_V11.12.py` | V11.12 | **Recommended** | Full application, latest V11 build. |
| `HELIX_V10.6.py` | V10.6 | Supported | Full application, last V10 build. |
| `engines/` | V5.2, V4, Fuzzy | Detection engines | Standalone engines + Fuzzy classifier. |

Run only one full application at a time. The detection engines can be imported or run separately.

---

## Table of contents

- [Overview](#overview)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Running HELIX](#running-helix)
- [Controls](#controls)
- [Generated files](#generated-files)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Security and privacy](#security-and-privacy)
- [Known limitations](#known-limitations)
- [Project structure](#project-structure)
- [Version history](#version-history)
- [License](#license)

---

## Overview

HELIX is a webcam-based driver monitoring system written in Python. It estimates drowsiness from
facial landmarks and head motion, drives a five-stage alarm escalation, and keeps the runtime split
into a small multi-process pipeline so that camera capture, face analysis, security checks, and
alarm control do not block one another.

This release keeps the V11 line (V11.12 as the recommended application) and the preceding V10.6
application, plus the V5.2 and V4 detection engines. V11.12 includes the newer security modules
(MQTT, sensor physics checks, liveness detection, secure control gateway helper, ISO/SAE 21434 clause-based audit logger (informational only))
and the forensic modules (encrypted audit trail, tamper-evident chain, behavioural profiler).

The application has no cloud dependency. Everything runs locally; Telegram and MQTT are optional
and disabled unless explicitly configured.

---

## Key features

### Detection and signal processing

- **MediaPipe Face Landmarker** for per-frame facial landmarks (offline model bundled in `models/`).
- **Eye Aspect Ratio (EAR)** with personalised baseline calibration.
- **Mouth Aspect Ratio (MAR)** with temporal windows and online baseline adaptation.
- **Head-pose / tilt analysis** for head-nod and instability detection.
- **Multi-factor drowsiness score** with confidence estimation.
- **2-state state-space Kalman filter** (`engines/StateSpaceKalman.py`): 2-state
  `[score, velocity]` model with `A/B/C/D` and `Q/R`, live `dt` from the FPS, and a scalar
  fallback (`kalman_filter_type`).
- **Fuzzy Logic classifier** (`engines/FuzzyDrowsinessClassifier.py`) fused into the score, with a
  time-confirmed fast escalation path and Kalman/hysteresis safety layer.
- **Five-stage alarm escalation** (warning → emergency) with configurable frame thresholds.
- **MPEG-inspired idle-skip** and **reflex-closure suppression** to reduce false alarms.

### Runtime and performance

- **Multi-process pipeline** with bounded queues and back-pressure (`put_latest` drop-oldest).
- **Default maximum-performance profile** (high-end: 640 px / 60 fps, real-time) with optional adaptive downgrade.
- **Bounded in-memory histories** (deques) to prevent long-session memory growth.

### Security and audit

- **HMAC-SHA256 integrity** on Detection, Security, and Control packets plus `FeedbackToken`,
  using a per-session key; raw `FramePacket` pixel data is not HMAC-signed.
- **Closed-loop feedback token** from the output layer back to capture.
- **AES-256-GCM encrypted forensic audit log** with tamper detection and DB integrity snapshots.
- **Local SHA-256 hash chain** for tamper-evident incident records.
- **Driver behavioural profiles** with per-driver baselines and anomaly scores.
- **Physics plausibility checks** on EAR/MAR/tilt jumps.
- **Liveness heuristics** for static-photo/video replay attempts (limited scope).
- **Monitor-only trust gate by default**: liveness/sensor findings are logged, never blocking the
  pipeline (`security_blocking_enabled=false`).
- **`SecureControlGateway` helper** with token authentication, replay checks, and fail-safe
  signaling; shipped commands are not currently routed through `verify_and_execute()`.
- **ISO/SAE 21434 clause-based audit categories** (informational only).

### Operator experience

- Real-time camera window with overlays and a **468-point Face Mesh** rendered from the same
  MediaPipe pass used for detection (no extra inference cost).
- **Voice alerts** using the best native OS voice (SAPI5 on Windows, `say` on macOS, Speech
  Dispatcher/`spd-say` on Linux). Synthetic beeps and sirens are disabled by default.
- **Monitor-only security gate**: liveness/sensor findings are logged but never block the video or
  alarm pipeline. Set `"security_blocking_enabled": true` in `config.json` to restore hard blocking.
- SQLite session analytics and a local performance report.
- Optional Telegram SOS messages and session report (opt-in).
- Optional MQTT publisher with TLS/mTLS (opt-in).

---

## Architecture

```
                 ┌──────────────────────────────────────────────────────────────┐
                 │                        Main process                          │
                 │  DrowsinessDetectionApp / OutputProcess                      │
                 │  UI · alarms · TTS · SQLite · reports · Telegram (optional)  │
                 └───────────────▲──────────────────────────┬───────────────────┘
                                 │ ControlPacket (HMAC)     │ FeedbackToken (HMAC)
                                 │                          ▼
 ┌──────────────┐   FramePacket  ┌───────────────┐  DetectionPacket  ┌────────────────┐
 │ Capture      │───────────────▶│ Detection     │──────────────────▶│ Security       │
 │ Process      │                │ Process       │                   │ Process        │
 │ camera ·     │◀───────────────│ MediaPipe ·   │                   │ sandbox ·      │
 │ preprocess · │  feedback gate │ EAR/MAR/tilt  │                   │ sensor checks ·  │
 │ brightness   │                │ yawn model    │                   │ liveness ·     │
 └──────────────┘                └───────────────┘                   │ audit · ACLSE  │
                                                                    └───────┬────────┘
                                                                            │ SecurityPacket (HMAC)
                                                                            ▼
                                                                    ┌────────────────┐
                                                                    │ Control        │
                                                                    │ Process        │
                                                                    │ Kalman ·       │
                                                                    │ hysteresis ·   │
                                                                    │ stage logic    │
                                                                    └───────┬────────┘
                                                                            │ ControlPacket (HMAC)
                                                                            ▼
                                                                    ┌────────────────┐
                                                                    │ OutputProcess  │
                                                                    │ (main process) │
                                                                    └────────────────┘
```

Pipeline responsibilities:

| Stage | Process | Responsibility |
|---|---|---|
| Capture | `CaptureProcess` | Camera, preprocessing, brightness EMA, frame-skip, feedback-token gate. |
| Detection | `DetectionProcess` | MediaPipe, EAR/MAR/head pose, calibration, idle-skip, reflex guard. |
| Security | `SecurityProcess` | Packet verification, sensor checks, liveness, ACLSE, audit hooks. |
| Control | `ControlProcess` | State-space Kalman, hysteresis, five-stage escalation, recovery. |
| Output | `OutputProcess` | Display, alarms/TTS, DB, metrics, reports, Telegram dispatch. |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the detailed timing and security model.

---

## Requirements

- A webcam (640×480 is a common target).
- Python 3.10, 3.11, or 3.12 (the pinned `numpy<2` and MediaPipe versions are chosen for these).
- Linux, Windows, or macOS; Linux and Windows are the primary targets.
- On Linux: Speech Dispatcher (`spd-say`) or `espeak-ng` for voice; `aplay` is only needed if synthetic beeps are re-enabled.

Debian/Ubuntu system packages:

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip python3-tk alsa-utils espeak-ng libgl1
```

---

## Installation

### 1. Get the project

```bash
git clone <your-repository-url> HELIX-V11
cd HELIX-V11
```

Or extract the ZIP release.

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate          # Linux / macOS
# .venv\Scripts\activate           # Windows (PowerShell)
python -m pip install --upgrade pip
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

The face-landmark model is bundled at `models/face_landmarker.task`. If it is missing, download it:

```bash
curl -L -o models/face_landmarker.task \
  https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task
```

### 4. Run

Recommended (V11.12):

```bash
python HELIX_V11.12.py
```

Historical alternative (V10.6):

```bash
python HELIX_V10.6.py
```

The detection engines in `engines/` are standalone:

```bash
python engines/HELIX_Detection_Engine_V5_2.py
python engines/HELIX_Detection_Engine_V4.py
```

---

## Configuration

HELIX reads `config.json` from the current working directory; built-in defaults are used if the
file does not exist. A safe starting point is in `config.example.json`:

```bash
cp config.example.json config.json
```

Important settings include: `camera_index`, `resize_width`, `max_fps`, the alarm stage frame
thresholds (`stage_1_frames` … `stage_5_frames`), the EAR/MAR/head thresholds, and the optional
integration switches (Telegram, MQTT, dashboard).

The drowsiness smoother is a 2-state state-space Kalman filter by default:
`kalman_filter_type` (`"state_space"` or `"scalar"`), `kalman_process_noise`,
`kalman_velocity_noise`, `kalman_measurement_noise`, and `kalman_nominal_dt` tune it. The scalar
mode is the legacy 1-D smoother and is kept only as a fallback.

### Environment variables

Credentials are never stored in the source tree.

| Variable | Purpose |
|---|---|
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Enable Telegram (both required). |
| `HELIX_MODEL_DIR` | Optional model directory. |
| `MQTT_HOST`, `MQTT_PORT` | Enable MQTT (opt-in). |
| `MQTT_CA_CERT`, `MQTT_CLIENT_CERT`, `MQTT_CLIENT_KEY` | TLS/mTLS material. |

Telegram and GPS are privacy-sensitive; enable them only with informed consent.

---

## Running HELIX

At startup the application:

1. Detects the hardware class and selects a performance profile.
2. Initialises the local databases and verifies their integrity.
3. Starts the security bundle and process pool.
4. Opens the camera and starts the capture/detection/security/control processes.
5. Shows the camera window in the main process.

A normal shutdown (ESC or Ctrl+C) closes the session, writes the final report, and releases all
processes and queues.

---

## Controls

| Key | Action |
|---|---|
| `ESC` | Stop the session and send the final report if Telegram is configured. |
| `R` | Reset the alarm state and control filter. |
| `S` | Trigger a manual SOS (Stage 5 path). |
| `T` | Print a notice; live reporting is reserved for session end. |

---

## Generated files

All runtime artifacts are written to the current working directory (or
`telegram_local_storage/` for attachments) and are excluded by `.gitignore`:

- `drowsiness_data.db`, `helix_blackbox.db`, `helix_profiles.db`
- `driver_aware_system_log.txt`, `driver_metrics_all.txt`
- `helix_forensic_audit.log`, `helix_db_integrity.json`, `iso21434_compliance.jsonl`
- `helix_custody_*.json`, `helix_evidence_*.json`
- `ieee_*.png`, `telegram_local_storage/`
- `config.json`

Back up or delete these files according to your data-retention policy. They can contain driver
photos, GPS coordinates, and behavioural data.

---

## Testing

The repository ships a lightweight, dependency-free static test suite. It verifies compilation,
class structure (including the restored `OutputProcess` in the full applications), and the absence
of embedded Telegram credentials.

```bash
python -m compileall -q HELIX_V11.12.py HELIX_V10.6.py engines tests
python -m unittest discover -s tests -v
```

All sources, tests, and detection engines pass `pyflakes` cleanly.

The GitHub Actions workflow in `.github/workflows/ci.yml` runs these checks on Python 3.10, 3.11,
and 3.12.

A full runtime test requires a camera, a display, and the dependencies in `requirements.txt`; it is
not executed in CI.

---

## Troubleshooting

### `ModuleNotFoundError: No module named 'cv2'` (or `mediapipe`, `cryptography`, `telegram`, `pyttsx3`)

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### `face_landmarker.task not found`

Place the model at `models/face_landmarker.task`, next to the script, or set:

```bash
export HELIX_MODEL_DIR=/absolute/path/to/models
```

### Camera does not open

- Close other applications using the webcam.
- Try another index: `"camera_index": 1` in `config.json`.
- On Linux, check permissions: `ls -l /dev/video*`.

### No sound / no voice

- The release speaks through the OS voice; synthetic beeps are disabled by default.
- Windows: voices are provided by SAPI5 (e.g. Zira/David). macOS: `say`.
- Linux: install `speech-dispatcher` (`spd-say`) and `espeak-ng`. If `spd-say` is missing the app
  falls back to `pyttsx3`/espeak.
- Set `"voice_alerts_enabled": false` to mute alerts, or `"voice_only_alerts": false` to restore the
  legacy beeps/sirens.

### Telegram messages are not sent

- Set **both** `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.
- Send `/start` to the bot once.

### Low FPS

- By default the release uses the high-end (real-time) profile: 640 px, 60 fps target, frame
  skip 1, adaptive downgrade disabled.
- The app requests **MJPG** (`camera_fourcc`) and the highest FPS the camera exposes. Some cameras
  still deliver only 7–15 fps in low light; the camera — not the application — is the hard limit.
- If you need a lower load, close browser tabs and video applications, or enable the adaptive
  downgrade in configuration.

---

## Security and privacy

### What the security layers do

- **Packet integrity:** signed `DetectionPacket`, `SecurityPacket`, `ControlPacket`, and
  `FeedbackToken` messages carry HMAC-SHA256 over safety-critical fields; raw `FramePacket` pixels
  are not separately signed. The key is generated per session with `os.urandom(32)` and shared by
  the local processes.
- **Forensic log:** AES-256-GCM authenticated encryption with a local key file.
- **Hash chain:** a local append-only SHA-256 chain for incident records.
- **ISO/SAE 21434 clause-based logging:** event categories use the standard's clause
  vocabulary as metadata (informational only).
- **Liveness:** blink/variance heuristics flag simple static-photo/replay attempts; production-grade
  presentation-attack detection is not provided.
- **Telegram/MQTT:** optional, opt-in, and off by default.

### Secrets

Earlier V11 and V10 development files contained an embedded Telegram bot token. This release
removes it. If you have ever run or shared an earlier build, **revoke that token with BotFather
and create a new one**. Never commit `.env`, `config.json`, bot tokens, MQTT credentials, or
private keys.

### Data handling

HELIX does **not** collect no data. It reads webcam frames and creates derived metrics, session
records, audit records, optional images, and generated reports; driver calibration and behavioural
profiles can persist. By default, output remains local. Optional Telegram, MQTT, GPS, or other
external services can transmit data when explicitly enabled. Sessions can contain driver images,
location coordinates, and behavioural profiles; treat the runtime directory as personal data.
Obtain informed consent before monitoring others, and before enabling Telegram, GPS, MQTT, or
long-term profiling.

See [docs/PRIVACY.md](docs/PRIVACY.md) for exactly what is processed, what is stored, what can
leave the device, generated files, local-only configuration, consent, and retention guidance.

---

## Known limitations

- **Not a validated safety or medical device.**
- **Single frontal face**; multiple faces, heavy occlusion, sunglasses, and extreme head poses
  degrade landmark quality.
- **Lighting sensitive**; very dark or back-lit scenes reduce EAR reliability.
- **Liveness is heuristic.**
- **Optional integrations are best-effort.**
- **No cloud or fleet backend.**

---

## Project structure

```
HELIX-V11/
├── HELIX_V11.12.py    # V11.12 — recommended full application
├── HELIX_V10.6.py            # V10.6 — full application (historical)
├── engines/
│   ├── FuzzyDrowsinessClassifier.py
│   ├── HELIX_Detection_Engine_V5_2.py
│   └── HELIX_Detection_Engine_V4.py
├── models/
│   ├── face_landmarker.task   # Offline MediaPipe model
│   └── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   └── PRIVACY.md
├── scripts/
├── tests/
├── .github/workflows/ci.yml
├── README.md
├── CHANGELOG.md
├── SECURITY.md
├── LICENSE
├── requirements.txt
├── requirements-dev.txt
├── config.example.json
├── .env.example
├── .gitignore
└── .gitattributes
```

---

## Version history

- **V11.12** — latest V11: security modules (MQTT, sensor checks, liveness, secure control gateway helper,
  ISO/SAE 21434 clause-based audit logger (informational only) plus forensic modules (encrypted audit, tamper-evident chain, profiler).
- **V10.6** — last V10: detection engine lineage with idle-skip and reflex-closure suppression.
- **V5.2 / V4** — standalone detection engines.

### Packaging fixes in this release

- Removed embedded Telegram credentials and personal chat IDs; Telegram is opt-in via
  `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.
- Restored the missing `OutputProcess` class in V11.12 (the original file had the same defect).
- Added `models/` to the model search path for the full applications.
- Guarded the Windows-only `winsound` import in V10.6 for non-Windows platforms.
- Added a static test suite and GitHub Actions CI.

---

## License

The HELIX source code is released under the Apache License 2.0 — see [LICENSE](LICENSE).

The bundled MediaPipe face-landmark model is a third-party artifact and is **not** covered by the
Apache 2.0 license. See [models/README.md](models/README.md) for its source and licensing information.
