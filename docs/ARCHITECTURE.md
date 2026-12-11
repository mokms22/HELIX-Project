# HELIX V11 / V10 — Architecture Notes

This document describes the runtime structure shared by `HELIX_V11.12.py` (V11.12) and
`HELIX_V10.6.py` (V10.6). It is intentionally implementation-oriented: it explains which
component owns each decision and where the timing/security boundaries are.

## 1. Process model

HELIX uses Python's `multiprocessing` with the `spawn` start method where available. This keeps
MediaPipe/OpenCV state out of the parent process and makes the pipeline explicit.

| Process | Type | Owns | Sends |
|---|---|---|---|
| Capture | `multiprocessing.Process` | Camera, preprocessing, brightness EMA, frame-skip, feedback gate | `FramePacket` |
| Detection | `multiprocessing.Process` | MediaPipe, EAR/MAR/head pose, calibration | `DetectionPacket` |
| Security | `multiprocessing.Process` | Sandbox verify, sensor checks, liveness, ACLSE, audit hooks | `SecurityPacket` |
| Control | `multiprocessing.Process` | Kalman filter, hysteresis, stage escalation/recovery | `ControlPacket` |
| Output | Main-process runtime object (`OutputProcess`) | Display, alarms/TTS, SQLite, reports, Telegram | `FeedbackToken` |

`OutputProcess` is deliberately not a separate OS process: OpenCV's HighGUI window and Tk (if
enabled) must live in the main thread. It is a normal class instantiated by
`DrowsinessDetectionApp.run()`.

### Queue topology

```
capture_queue   (maxsize=2)  Capture   -> Detection
detection_queue (maxsize=2)  Detection -> Security
security_queue  (maxsize=2)  Security  -> Control
control_queue   (maxsize=2)  Control   -> Output
feedback_queue  (maxsize=4)  Output    -> Capture
```

`put_latest()` implements drop-oldest back-pressure: a slow consumer never blocks the producer
indefinitely. The pipeline is therefore lossy under overload by design; the newest frame is always
preferred over a stale one.

## 2. Frame lifecycle

1. **Capture**
   - Reads a camera frame.
   - Applies resize and CLAHE preprocessing.
   - Computes a subsampled brightness EMA.
   - Waits for a valid `FeedbackToken` (unless the 2 s safety timeout fires).
   - Emits `FramePacket`.

2. **Detection**
   - Converts to RGB, runs MediaPipe Face Landmarker.
   - Computes EAR, MAR, head-roll/tilt, and auxiliary scoring metrics.
   - Applies temporal windows, yawn-confidence fusion, calibration data, idle-skip caching, and
     reflex-closure suppression.
   - Emits `DetectionMetrics` inside `DetectionPacket`, signed with the session HMAC key.

3. **Security**
   - Verifies the incoming packet HMAC and type.
   - Runs sensor physics/plausibility checks.
   - Runs liveness heuristics.
   - Updates ACLSE state from threat signals.
   - Writes audit/black-box/profile records at the configured rate.
   - Emits `SecurityPacket`, re-signed for the next boundary.

4. **Control**
   - Verifies the incoming packet HMAC.
   - Smooths the raw score with a **2-state state-space Kalman filter**
     (`x = [score, velocity]`, matrices `A/B/C/D`, `Q/R`, live `dt`); the legacy scalar 1D
     smoother remains available via `kalman_filter_type = "scalar"`.
   - Applies risk hysteresis, frame-weighted escalation, and recovery logic.
   - Emits `ControlPacket` with the current stage and alarm commands.

5. **Output**
   - Verifies the incoming packet HMAC.
   - Renders the camera overlay (or console output).
   - Updates SQLite/logs and alarm/TTS state.
   - Sends a signed `FeedbackToken` back to Capture.
   - Optionally dispatches Telegram reports on Stage-5 SOS and session end.

## 3. Alarm state machine

Drowsy frames are accumulated in frame-weighted units so that the same configuration behaves
consistently at 12/24/30/60 FPS.

- `awake_signal` reduces `drowsy_frames` and increases `alert_frames`.
- Drowsy states increase `drowsy_frames`; post-recovery monitoring doubles the increment for 10 s.
- Stage thresholds are `stage_1_frames` … `stage_5_frames`.
- Recovery requires a short alert window (`recovery_response_seconds`) and resets the risk state to
  `low` to avoid forcing a four-level descent.
- Manual SOS bypasses accumulation and forces the Stage-5 path.

### State-space estimation (Control layer)

`engines/StateSpaceKalman.py` implements a 2-state linear Gaussian state-space model:

```
x_k = A · x_{k-1} + B · u_{k-1} + w_k     w ~ N(0, Q)
z_k = C · x_k     + D · u_k     + v_k     v ~ N(0, R)
```

HELIX uses a 2-state constant-velocity model:

- `x = [drowsiness_score, drowsiness_velocity]`
- `A = [[1, dt], [0, 1]]`, `B = 0`, `C = [[1, 0]]`, `D = 0`
- `Q(dt) = diag(kalman_process_noise, kalman_velocity_noise) * (dt / kalman_nominal_dt)`
- `R = [[kalman_measurement_noise]]`
- `dt` comes from the live FPS (clamped to 1/120 … 1/5 s); `A` and `Q` are rebuilt per frame.
- The measurement update uses the Joseph covariance form for numerical stability.
- The generic `StateSpaceKalmanFilter` also supports MIMO measurements and control inputs for
  offline experiments; the application uses the SISO drowsiness configuration.
- `kalman_filter_type = "scalar"` restores the legacy 1-D smoother.

## 4. Security boundaries

The HMAC layer protects **integrity** on signed local pipeline boundaries:

- A per-session 32-byte key is generated in the parent before any process starts.
- `DetectionPacket`, `SecurityPacket`, `ControlPacket`, and `FeedbackToken` are signed. Signed
  Detection/Security/Control packet canonical strings include frame ID, timestamp, EAR, MAR, score,
  tilt, stage; pixel data is intentionally excluded for performance. `FeedbackToken` uses frame ID,
  monotonic timestamp, and nonce. Raw `FramePacket` pixels are not HMAC-signed.
- `hmac.compare_digest()` is used for verification.
- The feedback token closes the loop and makes unsolicited frame injection harder.

The trust gate (sensor physics checks + liveness) is **monitor-only by default**: findings are
written to the audit trail but packets are never marked `security_blocked`, so the video feed and
alarm escalation continue. Set `security_blocking_enabled = true` in `config.json` to restore hard
blocking. The HMAC packet checks always run and are independent of this switch.

The forensic layer protects **confidentiality and tamper evidence at rest**:

- AES-256-GCM records in `helix_forensic_audit.log`.
- SHA-256 integrity snapshots in `helix_db_integrity.json`.
- A local hash chain in `helix_blackbox.db` for incident records.

Neither layer provides network zero-trust, remote attestation, or protection against a compromised
host. See `SECURITY.md`.

## 5. Performance model

- The default profile is fixed **maximum performance / real time**: `high_end` (640 px processing
  width, 60 fps target, full thread pool, adaptive downgrade disabled).
- The capture layer requests **MJPG** (`camera_fourcc`) and the highest FPS the device exposes;
  unsupported formats are ignored by the driver.
- The adaptive manager remains available but is **opt-in**: when enabled, it can step down
  `high_end → balanced → low_end → efficiency → survival` under sustained pressure.
- The Face Mesh overlay reuses the landmarks from the detection pass and is drawn in
  `DetectionProcess`; it adds no second inference pass.
- Profiles change frame skip, processing width, camera resolution, display FPS, overlay detail, and
  metrics log interval.
- Startup grace and post-downgrade cooldown prevent oscillation.
- CPU affinity hints are applied on supported platforms.
- Long-session memory is bounded with deques for metrics, alert history, and behavioural windows.
- The default configuration does not cap native thread counts (`OMP_NUM_THREADS`,
  `OPENBLAS_NUM_THREADS`, `MKL_NUM_THREADS`, `NUMEXPR_NUM_THREADS`).

### Fuzzy classification path (active)

`engines/FuzzyDrowsinessClassifier.py` implements a Mamdani-style classifier that combines EAR, MAR,
head tilt, and ambient lighting into a drowsiness level and an alarm stage 0–5. Lighting is used for
confidence and EAR reliability, not as direct evidence of drowsiness.

`ControlProcess` imports the classifier and:

- **Fuses** `level × (0.5 + 0.5 × confidence) × 100` into the weighted score with `max()`, so Fuzzy
  Logic can add evidence but can never lower the existing score.
- **Fast path:** when the same fuzzy stage ≥ 2 is sustained for `fuzzy_confirm_seconds` (default
  0.5 s), it requests escalation one stage per update, capped at stage 3. Stages 4–5
  (critical/emergency + SOS) remain gated by the temporal frame counters.
- **Hold:** a confirmed fuzzy stage is held for `fuzzy_hold_seconds` (default 1.0 s) through brief
  EAR dropouts, preventing alarm start/stop flapping and repeated stage-1 triggers.
- **Safety layer:** Kalman smoothing, risk hysteresis, staged frame counters, awake/recovery logic
  and alarm stop conditions remain in control. Set `"fuzzy_logic_enabled": false` in `config.json`
  to fall back to weighted scoring only.
- Fuzzy stage, level, and confidence are stored on `DetectionMetrics` and shown in the HUD.

## 6. Failure behaviour

- A camera that never delivers a first frame sets a startup error and exits cleanly.
- A stalled output layer opens the feedback gate after 2 s, prioritising driver visibility over
  strict loop integrity.
- Security-blocked packets never advance or suppress an alarm; the last stage is held.
- Optional integrations fail closed (Telegram/MQTT disabled) or degrade to local logging.
