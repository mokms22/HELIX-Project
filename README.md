# HELIX V12

**Real-time driver fatigue monitoring with DSP, adaptive Kalman filtering, and a multi-process safety pipeline.**

![Python](https://img.shields.io/badge/python-3.10--3.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

> **Research prototype — not a medical device and not a certified automotive safety system.**
> HELIX is intended for research, teaching, and controlled experiments. Never use it as the
> only mechanism for detecting driver impairment or for triggering real-world emergency actions.

---

## Release contents

This repository contains the two V12 releases plus a legacy archive for downgrades:

| Path | Version | Status | Notes |
|---|---|---|---|
| `HELIX_V12_1.py` | **V12.1** | **Recommended** | Adds phase-switched Kalman filtering. |
| `HELIX_V12.py` | V12.0 | Historical | Original V12 detection upgrades. |
| `legacy/` | V11.12, V10.6, V5.2, V4 | Archived | Downgrade path for V11 and below. See [docs/DOWNGRADE.md](docs/DOWNGRADE.md). |

The V12 files are standalone applications; run only one at a time. Legacy builds are unsupported
archives and should run in a separate working directory.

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
- [Downgrading to V11 and below](#downgrading-to-v11-and-below)
- [Project structure](#project-structure)
- [Version history](#version-history)
- [License](#license)
- [Acknowledgements](#acknowledgements)

---

## Overview

HELIX is a single-application, webcam-based driver monitoring system written in Python. It
estimates drowsiness from facial landmarks and head motion, smooths the resulting score with a
Kalman filter, and drives a five-stage alarm escalation. The runtime is split into a small
multi-process pipeline so that camera capture, face analysis, security checks, and alarm control do
not block one another.

The V12 line focuses on three things:

1. **Detection quality** — multi-factor EAR/MAR/head-pose analysis with yawn/talking
   discrimination and reflex-closure suppression.
2. **Control quality** — V12.0 adds temporal/idle-skip improvements; V12.1 adds a phase-switched
   adaptive Kalman filter for personalised, post-calibration score tracking.
3. **Deployability** — offline face-landmark model, optional integrations, and a codebase that can
   be audited and run on modest hardware.

The application has no cloud dependency. Everything runs locally; Telegram and MQTT are optional
and disabled unless explicitly configured.

---

## Key features

### Detection and signal processing

- **MediaPipe Face Landmarker** for per-frame facial landmarks (offline model bundled in `models/`).
- **Eye Aspect Ratio (EAR)** with personalised baseline calibration.
- **Mouth Aspect Ratio (MAR)** with a six-factor yawn-confidence model that includes duration,
  spectral, smoothness, and speech-context features to reduce false yawns while talking.
- **Head-pose / tilt analysis** for head-nod and instability detection.
- **Multi-factor drowsiness score** with temporal windows and confidence estimation.
- **Five-stage alarm escalation** (warning → emergency) with configurable frame thresholds.
- **Reflex-closure suppression** (V12.0+) for sneeze/cough-like events to avoid false emergency
  alarms.
- **MPEG-inspired idle-skip** (V12.0+) in the detection engine: near-static frames skip MediaPipe
  while a safety cap forces periodic full processing.
- **Online MAR baseline adaptation** (V12.0+), in addition to the existing EAR baseline.

### Kalman and control

- **V12.0:** scalar Kalman smoothing with fixed process/measurement noise and risk hysteresis.
- **V12.1:** phase-switched Kalman architecture:
  - **Phase 1 (pre-calibration):** conservative fixed-noise scalar filter.
  - **Phase 2 (post-calibration):** `AdaptiveKalmanFilter` with:
    - confidence-driven measurement noise (`R`),
    - Sage–Husa innovation-based process-noise estimation (`Q`),
    - transition boosting for rapid physiological onset,
    - smooth handoff from the scalar filter (estimate + covariance).
- Five-stage escalation and fast recovery path with post-recovery monitoring.

### Runtime and performance

- **Multi-process pipeline** with bounded queues and back-pressure.
- **Hardware-class detection** (low-end / mid-range / high-end) with adaptive profiles from
  `high_end` down to `survival`.
- **Reactive adaptive performance manager** (both V12 releases) for FPS/RAM pressure.
- **CPU affinity and thread-priority hints** on supported platforms.
- **Bounded in-memory histories** (deques) to prevent long-session memory growth.

### Security and audit

- **HMAC-SHA256 packet integrity** between pipeline layers, using a per-session key.
- **Closed-loop feedback token** from the output layer back to capture.
- **AES-256-GCM encrypted forensic audit log** with tamper detection and DB integrity snapshots.
- **Local SHA-256 hash chain** for tamper-evident incident records (this is *not* a distributed
  blockchain).
- **Driver behavioural profiles** with per-driver baselines and anomaly scores.
- **Sensor authentication and physics plausibility checks**.
- **Liveness heuristics** for static-photo/video replay attempts (limited scope; see limitations).
- **Secure control gateway** with fail-safe-by-default command authentication.
- **ISO/SAE 21434-aligned audit categories** — event taxonomy and logging, not a certification.
- **Adaptive Closed-Loop Security Engine (ACLSE)** — switches the security stack between IDLE and
  ACTIVE based on threat signals.

### Operator experience

- Real-time camera window with overlays and stage/score indicators.
- Voice alerts (TTS), system beeps, and optional Telegram SOS messages.
- SQLite session analytics and a local performance report.
- IEEE-style figures for signal, alarm, latency, and performance analysis.
- Optional MQTT publisher with TLS/mTLS and HMAC-signed payloads.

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
 │ preprocess · │  feedback gate │ EAR/MAR/tilt  │                   │ sensor auth ·  │
 │ brightness   │                │ yawn model    │                   │ liveness ·     │
 └──────────────┘                └───────────────┘                   │ ACLSE · audit  │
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

### Pipeline responsibilities

| Stage | Process | Responsibility |
|---|---|---|
| Capture | `CaptureProcess` | Camera acquisition, resize/CLAHE preprocessing, brightness EMA, frame-skip control, feedback-token gate. |
| Detection | `DetectionProcess` | MediaPipe landmarks, EAR/MAR/head pose, yawn confidence, calibration, idle-skip, reflex guard. |
| Security | `SecurityProcess` | Packet verification, sensor authentication, liveness, ACLSE state, forensic/audit/black-box/profiler hooks. |
| Control | `ControlProcess` | Kalman smoothing, hysteresis, five-stage escalation, recovery, manual SOS/reset handling. |
| Output | `OutputProcess` | Display, alarms/TTS, database writes, metrics logs, reports, Telegram dispatch. |

### Timing model

- Capture → detection hand-off is bounded by small queue sizes.
- Alarm timing is expressed in frames so it scales with the configured FPS profile.
- All long-running network work (Telegram, MQTT, GPS) is kept off the detection path.
- V12.1 switches Kalman strategy once, on the calibration confidence gate; it does not oscillate.

---

## Requirements

### Hardware

- A webcam (720p is sufficient; 640×480 is the common target).
- A 4-core CPU and 4 GB RAM for the low-end profile.
- More CPU headroom allows the `balanced`/`high_end` profiles to be selected automatically.
- No GPU is required.

### Software

- **Python 3.10, 3.11, or 3.12** (MediaPipe wheels are not available for every newer Python).
- Linux, Windows, or macOS. Linux and Windows are the primary targets.
- `tkinter` is optional; the default single-window OpenCV mode does not require it.
- On Linux, `aplay` (from `alsa-utils`) is used for beeps, and `espeak-ng` is useful for TTS.
- On Debian/Ubuntu, install the system packages:

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip python3-tk alsa-utils espeak-ng libgl1
```

---

## Installation

### 1. Get the project

```bash
git clone <your-repository-url> HELIX-V12
cd HELIX-V12
```

If you downloaded the ZIP release, extract it and open a terminal in the extracted folder.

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

The face-landmark model is already included at `models/face_landmarker.task`. If it is missing,
download it once:

```bash
curl -L -o models/face_landmarker.task \
  https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task
```

You can also point HELIX at a model directory with `HELIX_MODEL_DIR`.

### 4. Run

Recommended (V12.1):

```bash
python HELIX_V12_1.py
```

Historical V12.0:

```bash
python HELIX_V12.py
```

On Linux/macOS you can use the launcher, which loads a local `.env` file if present:

```bash
./scripts/run.sh
```

---

## Configuration

HELIX reads `config.json` from the current working directory. If the file does not exist, built-in
defaults are used. A safe starting point is provided in `config.example.json`:

```bash
cp config.example.json config.json
```

Important settings:

| Key | Default | Description |
|---|---:|---|
| `camera_index` | `0` | OpenCV camera index. |
| `ear_threshold` | `0.20` | Eye-closure threshold before calibration. |
| `yawn_threshold` | `0.6` | MAR threshold for yawn evidence. |
| `head_nod_threshold` | `15.0` | Head-tilt threshold in degrees. |
| `resize_width` | `480` | Processing width; lower values reduce CPU load. |
| `max_fps` | `60` | Upper FPS target; the actual value is profile-dependent. |
| `stage_1_frames` … `stage_5_frames` | `30` … `150` | Alarm escalation thresholds. |
| `kalman_enabled` | `true` | Enable Kalman smoothing. |
| `kalman_process_noise` | `0.30` | Phase-1 process noise. |
| `kalman_measurement_noise` | `11.0` | Phase-1 measurement noise. |
| `risk_hysteresis_points` | `10` | Hysteresis band for risk-level transitions. |
| `dashboard_enabled` | `false` | Optional tkinter dashboard; off for lowest latency. |
| `telegram_enabled` | `false` | Automatically enabled when both Telegram variables are set. |
| `send_driver_photos` | `true` | Attach a snapshot to a Stage-5 SOS. |
| `send_performance_plots` | `true` | Attach report figures to Telegram. |
| `keep_telegram_files_local` | `true` | Keep generated artifacts under `telegram_local_storage/`. |

### Environment variables

Credentials are **never stored in the source tree**.

| Variable | Purpose |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Bot token from BotFather. Required for Telegram alerts. |
| `TELEGRAM_CHAT_ID` | Destination chat/user ID. Required for Telegram alerts. |
| `HELIX_MODEL_DIR` | Optional directory containing `face_landmarker.task`. |
| `MQTT_HOST` | Enables MQTT when set. |
| `MQTT_PORT` | MQTT broker port (default `8883`). |
| `MQTT_CA_CERT`, `MQTT_CLIENT_CERT`, `MQTT_CLIENT_KEY` | TLS/mTLS material. |
| `MQTT_USER`, `MQTT_PASS` | MQTT credentials. |

Example (Linux/macOS):

```bash
export TELEGRAM_BOT_TOKEN="123456:your-token"
export TELEGRAM_CHAT_ID="123456789"
python HELIX_V12_1.py
```

Or create `.env` and use `scripts/run.sh`:

```bash
cp .env.example .env
# edit .env, then:
./scripts/run.sh
```

> Telegram and GPS are privacy-sensitive. Enable them only with informed consent and a clear data
> retention policy.

---

## Running HELIX

Start the application from the repository root so that relative paths for the model, databases,
and reports remain predictable:

```bash
python HELIX_V12_1.py
```

At startup HELIX:

1. Detects the hardware class and selects a performance profile.
2. Initialises the local databases and verifies their integrity.
3. Starts the security bundle and adaptive performance manager.
4. Opens the camera and starts the capture/detection/security/control processes.
5. Shows the camera window in the main process.

A normal shutdown (ESC or Ctrl+C) closes the session, writes the final report, and releases all
processes and queues.

---

## Controls

| Key | Action |
|---|---|
| `ESC` | Stop the session, send the final report if Telegram is configured, and exit. |
| `R` | Reset the alarm state and control filter. |
| `S` | Trigger a manual SOS (Stage 5 path). |
| `T` | Print a notice; live reporting is intentionally reserved for session end. |
| `K` | Print a notice; IEEE/Kalman ad-hoc reports are disabled in the normal build. |

---

## Generated files

All runtime artifacts are written to the current working directory (or
`telegram_local_storage/` for attachments) and are excluded by `.gitignore`:

| File / pattern | Contents |
|---|---|
| `drowsiness_data.db` | Session metrics and alerts. |
| `helix_blackbox.db` | Tamper-evident incident records. |
| `helix_profiles.db` | Per-driver behavioural profiles. |
| `driver_aware_system_log.txt` | Application event log. |
| `driver_metrics_all.txt` | Per-frame metric CSV-like log. |
| `helix_forensic_audit.log` | AES-256-GCM encrypted forensic audit trail. |
| `helix_db_integrity.json` | Database integrity snapshot. |
| `iso21434_compliance.jsonl` | ISO/SAE 21434-aligned audit events. |
| `helix_custody_*.json`, `helix_evidence_*.json` | Chain-of-custody and evidence exports. |
| `ieee_*.png` | IEEE-style analysis figures. |
| `telegram_local_storage/` | Retained Telegram artifacts. |
| `config.json` | Local configuration (may contain personal preferences). |

Back up or delete these files according to your data-retention policy. They can contain driver
photos, GPS coordinates, and behavioural data.

---

## Testing

The repository ships a lightweight, dependency-free static test suite. It verifies the source
structure of **both** V12 releases (including the restored `OutputProcess` class), compilation of
the V12 and legacy files, and the absence of embedded Telegram credentials.

```bash
python -m compileall -q HELIX_V12.py HELIX_V12_1.py legacy tests
python -m unittest discover -s tests -v
```

Optional lint check:

```bash
pip install -r requirements-dev.txt
python -m pyflakes HELIX_V12.py HELIX_V12_1.py tests
```

The GitHub Actions workflow in `.github/workflows/ci.yml` runs these checks on Python 3.10, 3.11,
and 3.12.

A full runtime test requires a camera, a display, and the dependencies in `requirements.txt`; it is
not executed in CI.

---

## Troubleshooting

### `ModuleNotFoundError: No module named 'cv2'` (or `mediapipe`, `scipy`, `psutil`)

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

Make sure the virtual environment is the one used to launch the script.

### `face_landmarker.task not found`

Place the model at `models/face_landmarker.task` (recommended), next to the script, or set:

```bash
export HELIX_MODEL_DIR=/absolute/path/to/models
```

The file must be named exactly `face_landmarker.task`.

### `NameError: name 'OutputProcess' is not defined`

You are running an original, unfixed V12 file. Use the files in this release; the missing class
declaration has been restored in both `HELIX_V12.py` and `HELIX_V12_1.py`.

### Camera does not open

- Close other applications that are using the webcam.
- Try another index: `"camera_index": 1` in `config.json`.
- On Linux, check permissions and devices:

```bash
ls -l /dev/video*
v4l2-ctl --list-devices
```

- On some Linux desktops, OpenCV needs an X11/XWayland session. Try running under X11 if the
  window cannot be created.

### No sound / no voice

- Install `alsa-utils` for beeps and `espeak-ng` for `pyttsx3`.
- Verify `aplay -l` lists a playback device.
- On headless systems there is no audio device; alerts still appear in the log and UI.

### Telegram messages are not sent

- Set **both** `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`.
- Send `/start` to the bot once from the destination account.
- Confirm the machine can reach `api.telegram.org`.
- Check the log for `Telegram disabled` or `Telegram initialization failed`.
- HELIX intentionally sends only the final session report and Stage-5 SOS events in this build.

### `tkinter` errors

The default build does not require the dashboard. If you enable `dashboard_enabled`, install the
Tk bindings:

```bash
sudo apt install python3-tk
```

### MediaPipe installation fails on Python 3.13+

Use Python 3.10–3.12 in a virtual environment. This is a MediaPipe packaging constraint, not a
HELIX bug.

### `database is locked`

Keep the project on a local disk. SQLite WAL mode is enabled, but network shares and cloud-synced
folders can still break locking guarantees. Close other HELIX instances before starting a new one.

### Low FPS

- Let the adaptive profile settle; it needs a few seconds of telemetry.
- Lower `resize_width` (e.g. 416 or 360) and `max_fps` in `config.json`.
- Close browser tabs and video applications to free CPU.
- Disable optional integrations you do not use.

---

## Security and privacy

### What the security layers do

- **Packet integrity:** every inter-process packet carries an HMAC-SHA256 digest over
  safety-critical fields. The key is generated per session with `os.urandom(32)` and shared by the
  local processes. This detects accidental corruption and silent tampering; it is **not** network
  zero-trust, remote attestation, or encryption.
- **Forensic log:** AES-256-GCM authenticated encryption with a local key file. Losing the key
  makes the log unreadable.
- **Hash chain:** a local append-only SHA-256 chain makes later modification detectable. It is not a
  distributed ledger and provides no consensus or external timestamping.
- **ISO/SAE 21434-aligned logging:** event categories and audit fields follow the standard's
  vocabulary. This is an engineering alignment, not a certification or compliance claim.
- **Liveness:** blink/variance heuristics can reject some static-photo and simple replay attacks.
  It is not a production-grade presentation-attack-detection system.
- **Telegram/MQTT:** optional, opt-in, and off by default.

### Secrets

Earlier V12, V11, and V10 files in the original development folder contained an embedded Telegram
bot token. This release removes it from the V12 sources and from the archived legacy builds. If you
have ever run or shared an earlier build, **revoke that token with BotFather and create a new one**.
Never commit `.env`, `config.json`, bot tokens, MQTT credentials, or private keys.

### Data handling

Sessions can contain driver images, GPS coordinates, and behavioural profiles. Treat the runtime
directory as personal data. The default configuration keeps Telegram artifacts locally; disable
that only if your retention policy allows it. Use disk encryption and restrict file permissions on
shared machines.

### Reporting a vulnerability

Please do not open a public issue for a security vulnerability. See `SECURITY.md` for the private
reporting process and scope.

---

## Known limitations

- **Not a validated safety or medical device.** Thresholds are heuristics informed by published
  EAR/MAR/head-pose methods; this repository does not contain a peer-reviewed clinical validation.
- **Single frontal face.** Multiple faces, heavy occlusion, sunglasses, and extreme head poses
  degrade landmark quality.
- **Lighting sensitive.** Very dark or back-lit scenes reduce EAR reliability; the preprocessing
  pipeline mitigates but does not eliminate this.
- **Calibration matters.** Population thresholds are used until the personal baseline is learned.
- **Liveness is heuristic.** It is not robust against sophisticated replay or adversarial attacks.
- **Optional integrations are best-effort.** Telegram, MQTT, GPS, and TTS depend on third-party
  services, network access, and platform audio support.
- **Research metrics are experimental.** OPTC, proxy IEEE metrics, and the V12.1 adaptive Kalman
  tuning are analysis aids, not certified measurements.
- **No cloud or fleet backend.** Everything is local by design.

---

## Downgrading to V11 and below

The `legacy/` folder keeps the latest build of each older line:

| Target | File | Type |
|---|---|---|
| V11.12 | `legacy/HELIX_V11_12_honest.py` | Full application |
| V10.6 | `legacy/HELIX_V10.6.py` | Full application |
| V5.2 | `legacy/HELIX_Detection_Engine_V5_2.py` | Detection engine |
| V4 | `legacy/HELIX_Detection_Engine_V4.py` | Detection engine |

Run a legacy application from an **isolated working directory** so its databases, logs, and
reports do not mix with V12 artifacts:

```bash
mkdir -p runtime-v11
cd runtime-v11
python ../legacy/HELIX_V11_12_honest.py
```

The archive removes embedded Telegram credentials, makes Telegram opt-in, and restores the missing
`OutputProcess` class in V11.12. Detection logic is unchanged. Read
[docs/DOWNGRADE.md](docs/DOWNGRADE.md) before switching versions: database schemas and report
filenames are not guaranteed to be compatible across lines.

---

## Project structure

```
HELIX-V12/
├── HELIX_V12_1.py             # V12.1 — primary release
├── HELIX_V12.py               # V12.0 — historical release
├── legacy/
│   ├── HELIX_V11_12_honest.py # V11.12 — archived
│   ├── HELIX_V10.6.py         # V10.6 — archived
│   ├── HELIX_Detection_Engine_V5_2.py
│   ├── HELIX_Detection_Engine_V4.py
│   └── README.md
├── README.md
├── CHANGELOG.md
├── SECURITY.md
├── LICENSE
├── requirements.txt
├── requirements-dev.txt
├── config.example.json
├── .env.example
├── .gitignore
├── .gitattributes
├── .github/
│   └── workflows/
│       └── ci.yml
├── docs/
│   ├── ARCHITECTURE.md
│   └── DOWNGRADE.md
├── models/
│   ├── face_landmarker.task    # Offline MediaPipe model
│   └── README.md
├── scripts/
│   ├── run.sh
│   └── run.bat
└── tests/
    └── test_static.py
```

Runtime artifacts are created next to the script and are not tracked.

---

## Version history

See [CHANGELOG.md](CHANGELOG.md) for the full list. The V12 line:

- **V12.1 (recommended)** — phase-switched Kalman architecture:
  - adaptive measurement noise from detection confidence,
  - Sage–Husa process-noise estimation,
  - transition boosting for rapid fatigue onset,
  - scalar → adaptive handoff with covariance sync.
- **V12.0** — detection upgrades:
  - MPEG-inspired idle-skip,
  - reflex-closure suppression,
  - online MAR baseline adaptation.
- **Legacy archive** — V11.12, V10.6, V5.2, and V4 for downgrade and reproducibility.

### Packaging fixes in this release

- Restored the missing `class OutputProcess:` declaration in **both** V12 files and in V11.12. In
  the original files its methods were accidentally attached to `ControlProcess`, which made the
  pipeline fail at startup with `NameError: name 'OutputProcess' is not defined`.
- Removed embedded Telegram credentials and personal chat IDs from the V12 sources and the legacy
  archive; configuration is now environment-only.
- Added `models/` to the face-landmark model search path and corrected the offline instructions.
- Removed dead assignments and unused imports; both V12 sources now pass `pyflakes` cleanly.
- Added a static test suite, a downgrade guide, and GitHub Actions CI.

---

## License

The HELIX source code is released under the MIT License — see [LICENSE](LICENSE).

The bundled MediaPipe face-landmark model is a third-party artifact and is **not** covered by the
MIT license. See [models/README.md](models/README.md) for its source and licensing information.

---

## Acknowledgements

HELIX builds on the work of the open-source community, including MediaPipe, OpenCV, NumPy, SciPy,
Matplotlib, psutil, and python-telegram-bot. The drowsiness heuristics are inspired by published
EAR/MAR/head-pose literature; citations belong with the corresponding research publications.

If you use HELIX in academic work, describe it accurately as a research prototype and cite the
specific detection methodology you evaluated.
