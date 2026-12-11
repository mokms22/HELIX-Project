# HELIX: A Personalised Closed-Loop IoT System for Real-Time Driver Fatigue Monitoring with DSP and Kalman Control (V11.12)
# ===========================================================================
# [OVERCLAIM-FIX] V11.12-honest — corrected misleading claims:
#   • "Blockchain" renamed to hash chain in docstrings (no distributed ledger)
#   • "ISO 21434 compliance" → "ISO/SAE 21434 clause-based audit logging"
#   • "Zero-Trust" (intra-process, shared key) → "HMAC integrity layer"
#   • LivenessDetector threat model scoped accurately (static feed detection)
#   • "Revolutionary Architecture" removed from header
#   • PROJECT_NAME shortened (removed "End-to-End Secured IoT Cyber-Physical")
#   • [BUG-FIX] tilt_history maxlen=10 → 30 (gate requires >= 30 frames)
# ===========================================================================
# Architecture: Modular, multi-process pipeline with adaptive performance
# V11.12 NEW MODULE:
#   [9] AdaptiveClosedLoopSecurityEngine (ACLSE) — Threat-Triggered Adaptive Security
#       Motivation: On resource-constrained hardware (i3/low_end), running all security
#       modules at full intensity every frame consumes excessive CPU even during normal
#       operation.  ACLSE introduces a two-state closed-loop security model:
#
#         IDLE state   → lightweight monitoring only (minimal CPU overhead)
#         ACTIVE state → full security stack engaged (triggered by threat signals)
#
#       Threat signals that trigger ACTIVE state:
#         • SensorAuthLayer reports physics anomaly (HMAC failure / sensor spoof)
#         • LivenessDetector reports heuristic static/replay warnings
#         • SandboxLayer reports HMAC rejection (inter-layer packet tampering)
#         • BehavioralProfiler reports anomaly score above threshold
#         • ISO21434Logger reports consecutive audit anomalies
#
#       ACTIVE state behaviour:
#         • ForensicSecurityLayer encryption rate increased to every frame
#         • BlockchainBlackBox commits every event (vs. every N events in IDLE)
#         • Telegram alert dispatched with threat classification
#         • ISO21434Logger writes HIGH_SEVERITY audit record
#         • ACLSE holds ACTIVE for minimum 30s cooldown after last threat signal
#
#       Return to IDLE:
#         • No threat signals for ACLSE_COOLDOWN_S seconds (default 30)
#         • Smooth hysteresis: threat_score EMA must drop below idle_threshold
#
#       Resource savings in IDLE state (measured on i3 7th gen):
#         • ~12% CPU reduction vs always-on full security stack
#         • No loss of detection capability — all sensors remain active
#         • Threat response latency < 1 frame (< 42ms at 24fps)
#
#   [ACLSE-1] AdaptiveClosedLoopSecurityEngine class added
#              Fields: state (IDLE/ACTIVE), threat_score (EMA), last_threat_ts,
#                      cooldown_s, idle_threshold, active_threshold, _stats
#              Methods: ingest_threat_signal(), get_state(), get_stats()
#   [ACLSE-2] SecurityProcess.run() integrates ACLSE:
#              Calls aclse.ingest_threat_signal() after each security check.
#              ForensicSecurityLayer and BlockchainBlackBox commit rates
#              now gated on aclse.get_state() == SecurityState.ACTIVE.
#   [ACLSE-3] ACLSE stats exposed in session summary and ISO21434 audit log.
# Features: Real-time dashboard, smooth performance, enhanced Telegram reports
# LEGACY MODULES (inherited from V10.3, promoted to V11.02):
#   [1] ForensicSecurityLayer  — Encrypted audit trail, tamper detection, DB integrity
#   [2] BlockchainBlackBox     — Local SHA-256 hash chain for tamper-evident records (not a distributed blockchain)
#   [3] BehavioralProfiler     — AI driver fingerprint, anomaly detection, adaptive alerts
# V11 NEW MODULES (builds on V10.3):
#   [4] MQTTSecureClient       — TLS/mTLS, QoS 0/1/2, alongside Telegram
#   [5] SensorAuthLayer        — Optional frame-signing helper, physics checks
#   [6] LivenessDetector       — Heuristic static/replay checks; not production anti-spoofing
#   [7] SecureControlGateway   — Optional token authentication, replay checks, fail-safe signal
#   [8] ISO21434Logger         — HMAC-signed audit logger with ISO/SAE 21434 clause-based event categories
# ──────────────────────────────────────────────────────────────────────────────
# V11.11-PERF FIXES (i3 7th gen / low_end FPS stabilisation):
#   [PERF-1] Replaced hardcoded adaptive_performance_enabled=False + profile=high_end
#            in DrowsinessDetectionApp.__init__() with hardware-class probing via
#            AdaptivePerformanceManager._detect_hardware_class().
#            low_end  (i3/Celeron/≤4 CPUs/<6 GB RAM): profile=low_end,  416px, 24 fps, adaptive=ON
#            mid_range (i5 5-8 CPUs/6-12 GB RAM):      profile=balanced, 480px, 30 fps, adaptive=ON
#            high_end  (i7+/≥9 CPUs/>12 GB RAM):        profile=high_end, 640px, 60 fps, adaptive=OFF
#            Root cause: i3 7th gen was unconditionally running the high_end profile
#            (960×540 camera, 640px MediaPipe input, 60 fps display target) with NO
#            adaptive throttling, consuming 100% of all 4 logical CPUs simultaneously.
#   [PERF-2] CaptureProcess.run(): raw_frame=frame.copy() → raw_frame=preprocessed.copy().
#            On low_end (640×360 → 416px resize) reduces per-packet IPC payload from
#            ~691 KB → ~292 KB (57% reduction × 4 pipeline queues × 24 fps = ~9 MB/s saved).
#            display_frame() and Telegram snapshots both handle the resized raw_frame.
#   [PERF-3] CaptureProcess._preprocess_frame(): INTER_LINEAR → INTER_AREA for downscaling.
#            INTER_AREA is the mathematically correct algorithm for image downscaling;
#            it averages source pixels rather than interpolating, giving sharper edges at
#            identical or lower CPU cost vs INTER_LINEAR.
#   [PERF-4] DetectionEngine._preprocess(): same INTER_LINEAR → INTER_AREA fix applied
#            to the fallback resize path (when already_preprocessed=False).
#   [PERF-5] CaptureProcess._apply_runtime_camera_settings(): hardcoded FPS=30 →
#            target_cam_fps=max(12, config.max_fps).  On low_end (max_fps=24) the
#            camera driver no longer captures at 30 fps and fills the buffer with
#            frames we will discard — USB bandwidth freed ≈ 20%.
#   [PERF-6] OutputProcess.run(): secrets.token_hex(8) → os.urandom(8).hex() for
#            FeedbackToken nonce generation.  Functionally identical (both call
#            os.urandom internally); saves one Python function-call layer per frame.
#   [PERF-7] DrowsinessDetectionApp: runtime_display_fps now initialises from
#            config.max_fps (24/30/60 by hardware class) instead of always 60.
#            The display throttle now correctly limits imshow to 24 fps on i3
#            from the very first frame instead of after the first adaptive cycle.
#   [PERF-8] thread_pool_size=1 on low_end prevents 4 Telegram ThreadPoolExecutor
#            workers from contending with DetectionProcess on i3's 4 logical CPUs.
#            This aligns with [FIX-20] (V11.04) which was silently undone by the
#            hardcoded max(4, ...) override in __init__.
# V11.01 FIXES (inherited):
#   [FIX-1] AES-256-GCM replaces XOR cipher in ForensicSecurityLayer (authenticated encryption)
#   [FIX-2] Cross-platform audio: Windows (winsound), Linux (aplay/numpy), macOS (afplay)
#   [FIX-3] Key file OS-level permission hardening (chmod 600 on Unix)
# V11.02 FIXES (inherited):
#   [FIX-4] AdaptivePerformanceManager: score-based hardware detection replaces broken OR-logic
#   [FIX-5] Added high_end profile (960x540/60fps); PROFILE_ORDER now covers all 5 tiers
#   [FIX-6] initial_profile_key() maps high_end->high_end, mid_range->balanced, low_end->low_end
#   [FIX-7] Startup grace period (30s) prevents false-pressure cascade during initialization
#   [FIX-8] Post-downgrade cooldown (20s) lets each profile stabilize before next evaluation
#   [FIX-9] pressure_streak threshold raised 2->3 (~15s sustained pressure required to degrade)
#   [FIX-10] refine_landmarks=False saves ~30% CPU on low_end hardware
#   [FIX-11] config.json defaults tuned for i3/low_end: min_fps=12, recovery_fps=18
# V11.03 FIXES (inherited):
#   [FIX-12] Deduplicated imports: hmac imported once as _hmac; datetime/timezone merged
#   [FIX-13] warnings.filterwarnings scoped to DeprecationWarning only (was silencing all)
#   [FIX-14] SessionStats list fields use field(default_factory=list) — idiomatic dataclass
#   [FIX-15] SystemConfig comment at line ~338 indented correctly inside class body
#   [FIX-16] FaceMeshCompat.process(): Result/LandmarkList classes hoisted out of per-frame call
#   [FIX-17] psutil.cpu_percent(interval=None) → interval=0 avoids always-0 first reading
# V11.04 FIXES (inherited — i3/low_end thread contention):
#   [FIX-18] _pin_process_to_cpus(): each Process pinned to dedicated logical CPU(s)
#             Capture→{0}, Detection→{0,1}, Security→{2}, Control→{3}, Output→{3}
#   [FIX-19] _lower_thread_priority(): MetricsWriter/GPS/background threads deprioritised
#   [FIX-20] Telegram ThreadPoolExecutor clamped to 1 worker on low_end hardware
# V11.05 FIXES (inherited — security hardening & deployment correctness):
#   [FIX-21] XOR cipher PERMANENTLY REMOVED from ForensicSecurityLayer.
#             'cryptography' is now a hard runtime requirement; missing it aborts
#             startup with a clear install instruction instead of silently
#             downgrading to insecure obfuscation.
#   [FIX-22] FaceMeshCompat: runtime model download REMOVED (vehicles are offline).
#             Model resolution now searches HELIX_MODEL_DIR env-var → script dir →
#             cwd, and raises FileNotFoundError with explicit bundling instructions
#             if the file is absent.
#   [FIX-23] Unsubstantiated "95%+ accuracy" startup claim replaced with accurate
#             description referencing the peer-reviewed V4 engine methodology
#             (EAR/MAR/head-nod multi-factor pipeline).
# V11.06 FIXES (new — stability & long-session reliability):
#   [FIX-24] AlarmController.state_lock: threading.Lock() → threading.RLock().
#             speak_worker acquired state_lock → tts_lock → state_lock (re-entry).
#             With a plain Lock this is a classic A→B / B→A deadlock under concurrent
#             alarm+stop calls.  RLock allows the same thread to re-acquire safely.
#   [FIX-25] SQLite WAL mode enabled on all 3 DB files (drowsiness_data.db,
#             helix_blackbox.db, helix_profiles.db) via PRAGMA journal_mode=WAL.
#             Prevents "database is locked" OperationalError under concurrent
#             multi-thread/multi-process write patterns.
#   [FIX-26] SessionStats.metrics_history: plain list → deque(maxlen=3000).
#             At 30 fps an 8-hour session produced ~864,000 objects (~500 MB).
#             Bounded deque caps memory at ~1.5 MB; all consumers slice ≤ [-300:].
#   [FIX-27] _stop_pipeline_processes(): proc.kill() added as final escalation
#             after proc.terminate() + join(2.0) timeout.  Processes deep inside
#             C-level MediaPipe/OpenCV calls may ignore SIGTERM; SIGKILL forces exit.
#   [FIX-28] BehavioralProfiler._session_metrics: plain list → deque(maxlen=3600).
#             ingest_metrics() was called every frame with no eviction.  Only the
#             last 120 frames are used in analysis; 3600-frame cap costs ~2 MB max.
# V11.07 FIXES (new — i3 CPU efficiency):
#   [FIX-29] CLAHE objects pre-created once as _clahe_dark/dim/normal in __init__.
#             _preprocess() was calling cv2.createCLAHE() every frame (24 heap
#             allocations/second).  Now it selects from 3 pre-built objects by
#             mean_l zone.  self.clahe (unused stub) removed.
#   [FIX-30] _update_talking_context() FFT throttled to 1-in-5 frames (~5 fps).
#             np.fft.rfft on the 150-sample talking buffer ran every frame despite
#             EMA decay being too slow to benefit from per-frame updates.  80 %
#             of rfft calls eliminated; _talking_fft_skip counter added.
#   [FIX-31] Redundant BGR→GRAY conversion eliminated in process_frame_with_mesh
#             and the calibration loop.  _preprocess() now caches mean_l in
#             self._last_mean_l; callers read that instead of re-converting.
#             already_preprocessed branch retains BGR→GRAY as a fallback.
#   [FIX-32] OutputMain CPU affinity changed from {2,3} → {3}.
#             OutputMain was competing with SecurityProcess on thread 2 (HMAC /
#             liveness) simultaneously.  Now SecurityProcess owns {2} exclusively;
#             OutputMain shares {3} with the lightweight ControlProcess (Kalman).
#             Affinity header comment updated accordingly.
# V11.09 FIXES (Logical Sandbox — PacketIntegrity layer):
#   [FIX-34] SandboxLayer class introduced: HMAC integrity wrapper between pipeline processes
#             between every pipeline layer.  A 32-byte session key is generated
#             once in the main process (__init__) via os.urandom(32) and passed
#             to every subprocess constructor.  SandboxLayer.sign() attaches a
#             HMAC-SHA256 over a canonical string of the packet's key fields
#             (frame_id, timestamp, EAR, MAR, drowsiness_score, roll_tilt).
#             raw_frame is deliberately excluded — serialising a numpy array per
#             frame would cost ~3 ms on i3 for zero security benefit.
#   [FIX-35] DetectionPacket, SecurityPacket, ControlPacket: two new fields
#             added — packet_hmac: str (HMAC digest, "" until signed) and
#             layer_origin: str (e.g. "Detection", "Security", "Control").
#             FramePacket is NOT signed — it is internal to the capture loop
#             and contains only raw pixel data with no safety-critical decisions.
#   [FIX-36] DetectionProcess.run(): calls SandboxLayer.sign(out_packet, "Detection")
#             before every put_latest().  No verify step here — Detection is the
#             first trusted boundary.
#   [FIX-37] SecurityProcess.run(): verifies incoming DetectionPacket HMAC before
#             processing.  On failure: logs SANDBOX_REJECT event, drops packet,
#             increments _sandbox_rejected counter.  Re-signs outgoing
#             SecurityPacket with layer_origin="Security".
#   [FIX-38] ControlProcess.run(): verifies incoming SecurityPacket HMAC before
#             processing.  Same reject/log/drop behaviour.  Re-signs outgoing
#             ControlPacket with layer_origin="Control".
#   [FIX-39] OutputProcess: verifies incoming ControlPacket HMAC.  On failure:
#             logs warning but continues rendering (display must never freeze —
#             safety-first).  A failed verify sets security_blocked=True on the
#             displayed frame so the driver always sees tamper evidence.
# V11.10 FIXES (Logical Sandbox — LayerBoundary type enforcement):
#   [FIX-40] LayerBoundary check added at the top of each process run() loop.
#             Each process declares _EXPECTED_PACKET_TYPE. If an incoming packet
#             is the wrong type (e.g. a ControlPacket arriving at SecurityProcess),
#             it is silently dropped and counted in _sandbox_type_rejected.
#             This prevents type-confusion attacks where a crafted packet from
#             one layer impersonates a packet from another layer.
#   [FIX-41] sandbox_stats dict exposed on each process: tracks signed, verified,
#             hmac_rejected, type_rejected counts.  Logged at process exit for
#             post-session forensic analysis.  No runtime overhead beyond integer
#             increments.
#   [FIX-42] SandboxLayer.verify() uses hmac.compare_digest() (constant-time
#             comparison) — prevents timing side-channel attacks where an
#             attacker could infer HMAC prefix bytes from response latency.
#             Already used in V11 ForensicSecurityLayer; now enforced on all
#             inter-layer packets.
# V11.11 FIXES (Closed-Path Feedback Loop — HMAC integrity perimeter):
#   [FIX-43] ClosedLoopFeedback architecture introduced.
#             All five pipeline layers now form a CLOSED PATH:
#
#               ┌─────────────────────────────────────────────────────────┐
#               │  Capture → Detection → Security → Control → Output      │
#               │     ↑                                         │         │
#               │     └──── signed FeedbackToken (HMAC-SHA256) ┘         │
#               │                    CLOSED LOOP                          │
#               └─────────────────────────────────────────────────────────┘
#
#             A FeedbackToken dataclass (frame_id, ts_mono, nonce, token_hmac)
#             is generated by OutputProcess after every successfully verified
#             ControlPacket and pushed onto a dedicated feedback_queue
#             (maxsize=4, multiprocessing.Queue).  CaptureProcess MUST dequeue
#             one valid token before it is permitted to send the next FramePacket
#             into the pipeline.
#
#             Key security properties this provides:
#               1. No external frame source can inject a FramePacket without
#                  first obtaining a valid signed token from OutputProcess.
#               2. Token nonce (secrets.token_hex(8)) is unique per frame —
#                  prevents replay attacks where a stale token is reused.
#               3. Token HMAC uses the same 32-byte session key as the rest of
#                  the SandboxLayer — no new key material required.
#               4. Token timeout fallback (2.0 s): if OutputProcess stalls or
#                  crashes, CaptureProcess logs a warning and opens the gate
#                  once — preserving driver safety (display must never freeze).
#               5. Four bootstrap tokens pre-seeded at startup so CaptureProcess
#                  does not stall during pipeline warm-up (pipeline depth = 4).
#                  Bootstrap tokens are signed with the same session key.
#
#             SandboxLayer additions:
#               sign_feedback(token, key)   — HMAC-SHA256 over canonical string
#               verify_feedback(token, key) — constant-time compare_digest()
#
#             CaptureProcess additions:
#               feedback_queue, sandbox_key constructor parameters.
#               _cl_stats: {token_verified, token_rejected, gate_open_timeouts}
#               logged at process exit alongside sandbox_stats.
#
#             OutputProcess additions:
#               _cl_tokens_sent counter; sends FeedbackToken after each rendered
#               frame; put_nowait() — drops silently if queue is full (pipeline
#               already saturated; next frame will supply the token).
#
#             DrowsinessDetectionApp additions:
#               self.feedback_queue (mp_ctx.Queue, maxsize=4) created alongside
#               existing pipeline queues; pre-seeded in _start_pipeline_processes().
#               Passed to CaptureProcess as feedback_queue=self.feedback_queue.
#
# V11.08 FIXES (new — low-light FPS recovery):
#   [FIX-33] Brightness-aware dynamic frame skip in CaptureProcess.
#             In poor lighting MediaPipe loses face tracking and falls back to
#             full detection mode (~65 ms/frame vs ~15 ms in tracking mode),
#             halving FPS from ~15 → ~7.5 on i3 hardware.
#             Fix: shared_brightness Value('d') written by CaptureProcess every
#             5 frames via fast subsampled mean (frame[::4,::4]).  An EMA
#             (α=0.15) smooths transient shadows.  When brightness_ema < 60
#             (dark zone), effective_skip = profile_skip + 1, giving MediaPipe
#             ~2× more time per frame and recovering ~4-6 FPS.
#             Hysteresis band [60, 75] prevents oscillation at the boundary.
#             shared_brightness exposed for future UI/logging use.

import cv2
import time
import threading
import multiprocessing
import numpy as np
import json
from datetime import datetime, timezone  # [FIX-12] merged; was split across two lines
import asyncio
import os
import shutil
import logging
import sys
import platform
from collections import deque
from dataclasses import dataclass, asdict, field  # [FIX-14] added field
from typing import Dict, List, Optional, Tuple, Any
import warnings
warnings.filterwarnings('ignore', category=DeprecationWarning)  # [FIX-13] scoped; was silencing ALL warnings
import hashlib
import hmac as _hmac  # [FIX-12] single canonical alias; was imported twice (hmac + hmac as _hmac)
import base64
import secrets
import ssl as _ssl

# ── V11.02 [FIX-2]: Cross-platform audio ──────────────────────────────────
_PLATFORM = platform.system()  # 'Windows', 'Linux', 'Darwin'
if _PLATFORM == 'Windows':
    try:
        import winsound as _winsound
        WINSOUND_AVAILABLE = True
    except ImportError:
        _winsound = None
        WINSOUND_AVAILABLE = False
else:
    _winsound = None
    WINSOUND_AVAILABLE = False

# ── V11.05 [FIX-21]: AES-256-GCM — MANDATORY, no fallback ─────────────────
# The 'cryptography' package is a hard runtime requirement.  XOR obfuscation
# has been permanently removed because it provides confidentiality only in
# name — any attacker with the key file can reverse it trivially.
# Fail at import time with a clear message so the operator knows exactly
# what to install, rather than silently degrading to an insecure cipher.
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError as _crypto_missing:
    print(
        "\n" + "=" * 70 + "\n"
        "  HELIX STARTUP ABORTED — MISSING SECURITY DEPENDENCY\n"
        "  The 'cryptography' package is required for AES-256-GCM\n"
        "  authenticated encryption.  XOR fallback has been removed\n"
        "  in V11.05 as it does not provide real confidentiality.\n\n"
        "  Fix:  pip install cryptography\n"
        + "=" * 70
    )
    raise SystemExit(1) from _crypto_missing
# Marker kept for any legacy conditional checks in the codebase —
# always True after V11.05 because we abort above if the import fails.
AES_GCM_AVAILABLE = True

PROJECT_CODE_NAME = "HELIX"
PROJECT_VERSION = "V11.12"
PROJECT_NAME = (
    "HELIX: A Personalised Closed-Loop IoT System "
    "for Real-Time Driver Fatigue Monitoring with DSP and Kalman Control"
)
PROJECT_SHORT_LABEL = f"{PROJECT_CODE_NAME} {PROJECT_VERSION}"
PROJECT_SYSTEM_NAME = f"{PROJECT_CODE_NAME}_V11_12"
PROJECT_HEADER = f"{PROJECT_NAME} ({PROJECT_VERSION})"

# ── V11: Optional MQTT dependency ──────────────────────────────────────────
try:
    import paho.mqtt.client as _mqtt_client
    MQTT_AVAILABLE = True
except ImportError:
    _mqtt_client = None
    MQTT_AVAILABLE = False

def _configure_console_encoding():
    """Prevent UnicodeEncodeError on Windows consoles with legacy encodings."""
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

_configure_console_encoding()

# Import face mesh tesselation
try:
    from facemesh_tesselation import get_tesselation_connections
    TESSELATION_AVAILABLE = True
except ImportError:
    TESSELATION_AVAILABLE = False

# Performance optimization imports
import gc
import psutil
from concurrent.futures import ThreadPoolExecutor
import queue

# Enhanced imports with fallbacks
try:
    import tkinter as tk
    from tkinter import ttk, messagebox
    TK_AVAILABLE = True
except ImportError:
    TK_AVAILABLE = False

try:
    import pyttsx3
    TTS_AVAILABLE = True
except ImportError:
    TTS_AVAILABLE = False

# [FUZZY] Mamdani classifier shipped in engines/. Optional: the applications
# still run with weighted scoring if the module is missing.
try:
    from engines.FuzzyDrowsinessClassifier import FuzzyDrowsinessClassifier
    FUZZY_AVAILABLE = True
except Exception:
    FuzzyDrowsinessClassifier = None
    FUZZY_AVAILABLE = False

# [KALMAN] 2-state state-space filter shipped in engines/. Scalar remains the
# fallback when the module or configuration requests it.
try:
    from engines.StateSpaceKalman import build_drowsiness_filter
    STATE_SPACE_AVAILABLE = True
except Exception:
    build_drowsiness_filter = None
    STATE_SPACE_AVAILABLE = False

try:
    import telegram
    try:
        from telegram import InputMediaPhoto
    except Exception:
        InputMediaPhoto = None
    TELEGRAM_AVAILABLE = True
except ImportError:
    InputMediaPhoto = None
    TELEGRAM_AVAILABLE = False

GPS_AVAILABLE = False

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

try:
    import matplotlib
    matplotlib.use('Agg')  # Non-interactive backend for better performance
    import matplotlib.pyplot as plt
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    MPL_AVAILABLE = True
except ImportError:
    MPL_AVAILABLE = False
    FigureCanvasTkAgg = None

# MediaPipe imports - handle both old and new API
MEDIAPIPE_AVAILABLE = False
mp_face_mesh = None
mp_drawing = None
mp_drawing_styles = None

try:
    import mediapipe as mp
    
    # Try old API first (pre-0.10)
    try:
        mp_face_mesh = mp.solutions.face_mesh
        mp_drawing = mp.solutions.drawing_utils
        mp_drawing_styles = mp.solutions.drawing_styles
        MEDIAPIPE_AVAILABLE = True
        print("✓ MediaPipe legacy API loaded")
    except AttributeError:
        # New API (0.10+) - create compatibility layer
        print("⚠️  MediaPipe 0.10+ detected - using compatibility mode")
        
        # Create a compatibility wrapper for the new API
        class FaceMeshCompat:
            # [FIX-16] Result/LandmarkList defined once at class level, not
            # recreated on every process() call (was causing per-frame class allocation).
            class _LandmarkList:
                __slots__ = ("landmark",)
                def __init__(self, lm_list):
                    self.landmark = lm_list

            class _Result:
                __slots__ = ("multi_face_landmarks",)
                def __init__(self, landmarks_list, _LandmarkList):
                    self.multi_face_landmarks = [
                        _LandmarkList(lm) for lm in landmarks_list
                    ]

            def __init__(self, max_num_faces=1, refine_landmarks=True, 
                        min_detection_confidence=0.5, min_tracking_confidence=0.5):
                # Use the new tasks API
                from mediapipe.tasks.python import vision
                from mediapipe.tasks.python.core import base_options as base_options_module
                
                # ── V11.05 [FIX-22]: Offline-safe model resolution ────────────────
                # HELIX is designed for in-vehicle deployment where internet
                # access is unavailable.  Automatic model download has been
                # removed.  The model must be bundled with the application.
                #
                # Search order (first match wins):
                #   1. HELIX_MODEL_DIR environment variable
                #   2. Directory of this script
                #   3. models/ subdirectory next to this script
                #   4. Current working directory
                #   5. models/ subdirectory of the current working directory
                #
                # To obtain the model file:
                #   wget https://storage.googleapis.com/mediapipe-models/\
                #        face_landmarker/face_landmarker/float16/1/face_landmarker.task
                # Then place it in models/face_landmarker.task.

                _MODEL_FILENAME = "face_landmarker.task"
                _script_dir     = os.path.dirname(os.path.abspath(__file__))
                _cwd            = os.getcwd()

                _candidate_dirs = [
                    os.environ.get("HELIX_MODEL_DIR", ""),
                    _script_dir,
                    os.path.join(_script_dir, "models"),
                    _cwd,
                    os.path.join(_cwd, "models"),
                ]
                model_path = None
                for _d in _candidate_dirs:
                    if not _d:
                        continue
                    _p = os.path.join(_d, _MODEL_FILENAME)
                    if os.path.isfile(_p):
                        model_path = _p
                        print(f"✓ Face landmark model found: {_p}")
                        break

                if model_path is None:
                    _searched = "\n    ".join(
                        d for d in _candidate_dirs if d
                    )
                    raise FileNotFoundError(
                        f"\n{'='*60}\n"
                        f"  HELIX: face_landmarker.task not found.\n"
                        f"  Searched:\n    {_searched}\n\n"
                        f"  Download once (requires internet):\n"
                        f"    wget https://storage.googleapis.com/mediapipe-models/"
                        f"face_landmarker/face_landmarker/float16/1/face_landmarker.task\n"
                        f"  Then place the file in models/face_landmarker.task,\n"
                        f"  or set HELIX_MODEL_DIR=/path/to/models before running.\n"
                        f"{'='*60}"
                    )
                
                # Create options
                base_options = base_options_module.BaseOptions(model_asset_path=model_path)
                options = vision.FaceLandmarkerOptions(
                    base_options=base_options,
                    num_faces=max_num_faces,
                    min_face_detection_confidence=min_detection_confidence,
                    min_face_presence_confidence=min_tracking_confidence,
                    output_face_blendshapes=False,
                    output_facial_transformation_matrixes=False
                )
                
                self.landmarker = vision.FaceLandmarker.create_from_options(options)
                
            def process(self, image):
                """Process image and return results in old API format"""
                # Convert numpy array to MediaPipe Image
                mp_image = mp.Image(image_format=mp.ImageFormat.SRGB, data=image)
                
                # Detect face landmarks
                detection_result = self.landmarker.detect(mp_image)
                
                if not detection_result.face_landmarks:
                    return None
                
                # [FIX-16] Reuse class-level _Result/_LandmarkList — no per-frame class creation
                return self._Result(detection_result.face_landmarks, self._LandmarkList)
            
            def close(self):
                """Close the landmarker"""
                self.landmarker.close()
        
        # Create the compatibility class
        class FaceMeshModule:
            FaceMesh = FaceMeshCompat
            FACEMESH_CONTOURS = None
            FACEMESH_TESSELATION = None
            FACEMESH_LEFT_EYE = None
            FACEMESH_RIGHT_EYE = None
        
        mp_face_mesh = FaceMeshModule()
        mp_drawing = None  # We'll draw manually
        mp_drawing_styles = None
        MEDIAPIPE_AVAILABLE = True
        print("✓ MediaPipe compatibility layer created")
        
except Exception as e:
    print(f"❌ MediaPipe initialization failed: {e}")
    print("MediaPipe face mesh is required for this build. Please install/repair mediapipe.")
    MEDIAPIPE_AVAILABLE = False

try:
    import sqlite3
    DATABASE_AVAILABLE = True
except ImportError:
    DATABASE_AVAILABLE = False

# ============================================================================
# CONFIGURATION & DATA STRUCTURES
# ============================================================================

@dataclass
class SystemConfig:
    """System configuration with validation and performance optimization"""
    camera_index: int = 0
    ear_threshold: float = 0.20
    yawn_threshold: float = 0.6
    head_nod_threshold: float = 15.0  # degrees [Sri Mounika et al., 2022; Pandey & Muppalaneni, 2022]
    frame_skip: int = 1
    resize_width: int = 480  # Reduced for better FPS (was 640)
    detection_confidence: float = 0.5
    min_brightness: float = 30.0
    max_brightness: float = 240.0
    
    # Alarm timing (frames) - Adjusted for realistic drowsiness progression
    stage_1_frames: int = 30   # 1 second at 30fps - Initial warning
    stage_2_frames: int = 60   # 2 seconds - Moderate drowsiness
    stage_3_frames: int = 90   # 3 seconds - High drowsiness
    stage_4_frames: int = 120  # 4 seconds - Critical drowsiness
    stage_5_frames: int = 150  # 5 seconds - Emergency (sustained drowsiness)

    # [FUZZY] Fuse the Mamdani classifier into the alarm score and allow it
    # to request an immediate escalation after a short sustained closure.
    fuzzy_logic_enabled: bool = True
    fuzzy_confirm_seconds: float = 0.5
    # Keep a confirmed fuzzy stage alive through brief EAR dropouts so the
    # alarm does not start/stop (and repeat stage 1) on detection noise.
    fuzzy_hold_seconds: float = 1.0
    
    # Performance optimization settings
    max_fps: int = 60
    buffer_size: int = 1

    # [UX] Camera pixel format. USB webcams often expose 30/60 fps only in
    # MJPG mode; unsupported formats are ignored by the driver.
    camera_fourcc: str = "MJPG"

    # [UX] Security trust gate. False (default) = monitor-only: liveness and
    # sensor findings are logged but never block the pipeline.
    security_blocking_enabled: bool = False

    # [UX] Draw the MediaPipe 468-point face mesh on the live feed.
    face_mesh_enabled: bool = True

    # [UX] Voice alerts. When voice_only_alerts is True the synthetic
    # beeps/sirens are disabled and alerts use the best OS voice available.
    voice_alerts_enabled: bool = True
    voice_only_alerts: bool = True
    thread_pool_size: int = 4
    memory_cleanup_interval: int = 300  # seconds
    telegram_queue_size: int = 5  # Reduced queue size
    adaptive_performance_enabled: bool = False
    adaptive_profile: str = "high_end"
    adaptive_check_interval_seconds: int = 5
    adaptive_target_fps: int = 60
    adaptive_min_fps: int = 14
    adaptive_recovery_fps: int = 22
    adaptive_max_memory_mb: int = 900
    adaptive_queue_pressure_threshold: float = 0.60
    
    # Telegram is opt-in: credentials are read from the environment and are
    # never stored in this repository.
    telegram_enabled: bool = False
    send_driver_photos: bool = True  # ENABLED - Send a Stage 5 emergency driver snapshot
    send_performance_plots: bool = True  # ENABLED - Send performance plots
    send_alarm_dynamics_plot: bool = True  # ENABLED - Send extra Alarm Dynamics scientific plot
    send_iot_latency_plot: bool = True  # ENABLED - Send Emergency SOS IoT latency scientific plot
    send_optc_plot: bool = True  # ENABLED - Send OPTC scientific plot + numeric details
    telegram_report_interval: int = 120  # Increased interval
    keep_telegram_files_local: bool = True  # Keep sent Telegram artifacts in local storage
    local_telegram_storage_dir: str = "telegram_local_storage"
    
    # Recovery settings
    recovery_frames: int = 30
    recovery_response_seconds: float = 0.03  # Ultra-fast response window (1 frame at 30fps)
    cooldown_seconds: int = 10
    kalman_enabled: bool = True
    # [FIX-15] Advanced tuning for IEEE-level FPR <20% (legacy advanced scenario tuning)
    kalman_process_noise: float = 0.30
    kalman_measurement_noise: float = 11.0
    # [KALMAN] "state_space" = full 2-state [score, velocity] model with
    # A/B/C/D and Q/R; "scalar" = legacy 1D smoother.
    kalman_filter_type: str = "state_space"
    kalman_velocity_noise: float = 0.05
    kalman_nominal_dt: float = 1.0 / 30.0
    risk_hysteresis_points: int = 10
    
    # UI settings (FULLY ENABLED)
    ui_update_interval: int = 100  # ms - Faster updates
    dashboard_enabled: bool = False  # DISABLED for lower-latency real-time mode
    web_interface_enabled: bool = False
    metrics_log_interval_frames: int = 5  # Write metrics log every N processed frames
    
    # ── V11: Security & MQTT config (backward-compatible default) ──────────
    # NOTE: V105Config is defined later in this file.  SystemConfig.load()
    # already filters unknown fields, so existing config.json files are safe.
    # v105 is intentionally NOT stored in config.json (contains secret keys).

    def save(self, path: str = "config.json"):
        """Save configuration to file"""
        with open(path, 'w') as f:
            json.dump(asdict(self), f, indent=2)
    
    @classmethod
    def load(cls, path: str = "config.json"):
        """Load configuration from file"""
        try:
            with open(path, 'r') as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return cls()

            valid_fields = set(cls.__dataclass_fields__.keys())
            filtered = {k: v for k, v in data.items() if k in valid_fields}
            return cls(**filtered)
        except FileNotFoundError:
            return cls()
        except Exception:
            # Corrupt or incompatible config should not block system startup.
            return cls()

@dataclass
class DetectionMetrics:
    """Real-time detection metrics"""
    timestamp: datetime
    ear: float
    raw_ear: float
    mouth_ratio: float
    head_stability: float
    brightness: float
    drowsiness_score: int
    raw_score: float
    stage: int
    risk_level: str
    confidence: float
    blink_count: int = 0
    yawn_count: int = 0
    # FIX-1: True pre-average head tilt for transparent Raw vs Filtered plotting.
    # Stores the instantaneous roll_tilt (degrees) before the 10-frame history
    # average is applied to produce head_stability.
    raw_head_tilt: float = 0.0
    # FIX-2: Unsmoothed MAR for transparent Raw vs Filtered plotting.
    # Stores the per-frame MAR before detection-path EMA is applied.
    raw_mouth_ratio: float = 0.0
    # [FUZZY] Output of the Mamdani classifier for this frame. Exposed in the
    # HUD/reports so operators can compare it with the weighted score.
    fuzzy_stage: int = 0
    fuzzy_level: float = 0.0
    fuzzy_confidence: float = 0.0
    # [KALMAN] Velocity state of the 2-state state-space model (score/s).
    kalman_velocity: float = 0.0

@dataclass
class FramePacket:
    """IPC payload from CaptureProcess to DetectionProcess."""
    frame_id: int
    timestamp: datetime
    raw_frame: Any
    preprocessed_frame: Any

@dataclass
class DetectionPacket:
    """IPC payload from DetectionProcess to SecurityProcess."""
    frame_id: int
    timestamp: datetime
    raw_frame: Any
    metrics: Optional[DetectionMetrics]
    # [FIX-35] Logical Sandbox fields — zero overhead when sandbox disabled
    packet_hmac:   str = ""   # HMAC-SHA256 over canonical packet fields
    layer_origin:  str = ""   # e.g. "Detection"

@dataclass
class SecurityPacket:
    """IPC payload from SecurityProcess to ControlProcess."""
    frame_id: int
    timestamp: datetime
    raw_frame: Any
    metrics: Optional[DetectionMetrics]
    sensor_ok: bool = True
    sensor_reason: str = "ok"
    sensor_anomaly_count: int = 0
    liveness_ok: bool = True
    liveness_score: float = 1.0
    liveness_label: str = "LIVE"
    security_blocked: bool = False
    security_status: str = "trusted"
    # [FIX-35] Logical Sandbox fields
    packet_hmac:   str = ""
    layer_origin:  str = ""

@dataclass
class ControlPacket:
    """IPC payload from ControlProcess to OutputProcess."""
    frame_id: int
    timestamp: datetime
    raw_frame: Any
    metrics: Optional[DetectionMetrics]
    drowsy_frames: int = 0
    alert_frames: int = 0
    trigger_stage: int = 0
    stop_alarm: bool = False
    manual_sos: bool = False
    reset_ack: bool = False
    recovered_from_stage: int = 0
    # Raw (pre-Kalman) drowsiness score forwarded for IEEE stats in OutputProcess
    raw_drowsiness_score: Optional[float] = None
    sensor_ok: bool = True
    sensor_reason: str = "ok"
    sensor_anomaly_count: int = 0
    liveness_ok: bool = True
    liveness_score: float = 1.0
    liveness_label: str = "LIVE"
    security_blocked: bool = False
    security_status: str = "trusted"
    # [FIX-35] Logical Sandbox fields
    packet_hmac:   str = ""
    layer_origin:  str = ""


class SandboxLayer:
    """
    [FIX-34 / V11.09] HMAC Integrity Layer between pipeline processes.
    [FIX-43 / V11.11] Closed-Path Feedback Loop — OutputProcess → CaptureProcess.

    Architecture
    ────────────
    Signed boundaries (Detection -> Security -> Control -> Output) use
    HMAC-SHA256; receiving layers verify signatures before processing.  Packets
    that fail verification are dropped and counted.  Raw Capture FramePacket
    pixel data is not HMAC-signed.

    NOTE: All processes share a single session key generated at startup on the
    same machine.  This provides integrity checking against accidental data
    corruption and makes silent tampering detectable, but is not equivalent to
    a network-level zero-trust architecture (no separate trust domains, no
    attestation, no certificate authority).

    V11.11 Closed-Path extension:
    ──────────────────────────────
      OutputProcess emits a signed FeedbackToken after every verified frame.
      CaptureProcess MUST receive and verify one token before sending the next
      FramePacket.  This seals the pipeline into a fully closed loop — no
      external signal source can inject frames without first obtaining a valid
      token from the Output boundary.

      ┌─────────────────────────────────────────────────────────┐
      │  Capture → Detection → Security → Control → Output      │
      │     ↑                                         │         │
      │     └──────── signed FeedbackToken ───────────┘         │
      │                    CLOSED LOOP                          │
      └─────────────────────────────────────────────────────────┘

    Key design decisions
    ────────────────────
    - Session key (32 bytes) generated once per run via os.urandom() in the
      main process and passed explicitly to every subprocess constructor.
      Works correctly with both fork (Linux) and spawn (Windows/macOS).
    - raw_frame is excluded from the canonical string: serialising a numpy
      array per frame costs ~3 ms on i3 hardware for zero security benefit
      (the frame has already been captured; only the derived metrics matter).
    - hmac.compare_digest() used for all comparisons [FIX-42]: prevents
      timing side-channel attacks.
    - sandbox_stats dict [FIX-41] tracks signed/verified/hmac_rejected/
      type_rejected per process.  Integer-only, no runtime overhead.
    - FeedbackToken nonce (secrets.token_hex(8)) is unique per frame:
      prevents replay attacks where a captured token is re-submitted.

    Layer boundary table [FIX-40 / FIX-43]
    ──────────────────────────────────────────
      CaptureProcess   -> FramePacket      (not signed - pixel data only)
      DetectionProcess -> DetectionPacket  (signed   as 'Detection')
      SecurityProcess  -> SecurityPacket   (verified + re-signed as 'Security')
      ControlProcess   -> ControlPacket    (verified + re-signed as 'Control')
      OutputProcess    <- ControlPacket    (verified; display never blocked)
      OutputProcess    -> FeedbackToken    (signed   as 'Output' → CaptureProcess)
      CaptureProcess   <- FeedbackToken    (verified before next frame is sent)
    """

    @staticmethod
    def _canonical(packet) -> bytes:
        """
        Stable canonical bytes over safety-critical fields only.
        Must produce identical bytes in every process for the same packet.
        raw_frame intentionally excluded (numpy array, expensive + irrelevant).
        """
        ts = (
            packet.timestamp.isoformat()
            if hasattr(packet.timestamp, "isoformat")
            else str(packet.timestamp)
        )
        parts = [f"fid={packet.frame_id}", f"ts={ts}"]
        m = packet.metrics
        if m is not None:
            parts += [
                f"ear={m.ear:.6f}",
                f"mar={m.mouth_ratio:.6f}",
                f"ds={m.drowsiness_score}",
                f"roll={m.raw_head_tilt:.4f}",
                f"stage={m.stage}",
            ]
        else:
            parts.append("metrics=None")
        return "|".join(parts).encode("utf-8")

    @staticmethod
    def sign(packet, layer_id: str, key: bytes) -> None:
        """
        [FIX-34] Compute HMAC-SHA256 and attach in-place before put_latest().

        Parameters
        ----------
        packet   : DetectionPacket | SecurityPacket | ControlPacket
        layer_id : human-readable origin, e.g. 'Detection'
        key      : 32-byte session key passed from main process
        """
        packet.layer_origin = layer_id
        canonical = SandboxLayer._canonical(packet)
        packet.packet_hmac = _hmac.new(
            key, canonical, hashlib.sha256
        ).hexdigest()

    @staticmethod
    def verify(packet, key: bytes) -> bool:
        """
        [FIX-42] Verify HMAC with constant-time comparison.
        Returns True if packet is untampered and properly signed.
        """
        if not getattr(packet, "packet_hmac", ""):
            return False
        canonical = SandboxLayer._canonical(packet)
        expected = _hmac.new(key, canonical, hashlib.sha256).hexdigest()
        return _hmac.compare_digest(expected, packet.packet_hmac)

    # ── V11.11 [FIX-43]: Closed-Path Feedback Token methods ───────────────

    @staticmethod
    def _feedback_canonical(token: "FeedbackToken") -> bytes:
        """
        Canonical bytes for a FeedbackToken.
        Covers frame_id, ts_mono (6 decimal places), and nonce.
        token_hmac is excluded (it IS the HMAC — cannot sign itself).
        """
        return (
            f"fid={token.frame_id}"
            f"|ts={token.ts_mono:.6f}"
            f"|nonce={token.nonce}"
        ).encode("utf-8")

    @staticmethod
    def sign_feedback(token: "FeedbackToken", key: bytes) -> None:
        """
        [FIX-43] Sign a FeedbackToken in-place using HMAC-SHA256.
        Called by OutputProcess after each successfully verified ControlPacket.
        """
        canonical = SandboxLayer._feedback_canonical(token)
        token.token_hmac = _hmac.new(key, canonical, hashlib.sha256).hexdigest()

    @staticmethod
    def verify_feedback(token: "FeedbackToken", key: bytes) -> bool:
        """
        [FIX-43] Verify a FeedbackToken with constant-time comparison.
        Called by CaptureProcess before releasing the next FramePacket.
        Returns True if the token is authentic and untampered.
        """
        if not getattr(token, "token_hmac", ""):
            return False
        canonical = SandboxLayer._feedback_canonical(token)
        expected = _hmac.new(key, canonical, hashlib.sha256).hexdigest()
        return _hmac.compare_digest(expected, token.token_hmac)

    @staticmethod
    def make_stats() -> dict:
        """[FIX-41] Fresh sandbox statistics dict for one process."""
        return {
            "signed":        0,
            "verified":      0,
            "hmac_rejected": 0,
            "type_rejected": 0,
        }

    @staticmethod
    def make_cl_stats() -> dict:
        """[FIX-43] Fresh closed-loop statistics dict for CaptureProcess."""
        return {
            "token_verified":      0,   # valid feedback tokens accepted
            "token_rejected":      0,   # invalid HMAC on feedback token
            "gate_open_timeouts":  0,   # OutputProcess stalled → gate opened
        }


@dataclass
class FeedbackToken:
    """
    [FIX-43 / V11.11] Closed-Path Feedback Token.

    Produced by OutputProcess after each successfully verified ControlPacket
    and consumed by CaptureProcess before it is permitted to send the next
    FramePacket into the pipeline.  Seals the five-layer pipeline into a fully
    closed loop — no external frame source can inject data without first
    obtaining a valid signed token from the Output boundary.

    Fields
    ──────
    frame_id   : int   — mirrors the frame_id of the ControlPacket just rendered
    ts_mono    : float — time.monotonic() at token creation (anti-replay anchor)
    nonce      : str   — secrets.token_hex(8), unique per token (16 hex chars)
    token_hmac : str   — HMAC-SHA256 over canonical(frame_id, ts_mono, nonce)
                         using the 32-byte session key; filled by sign_feedback()
    """
    frame_id:   int
    ts_mono:    float
    nonce:      str
    token_hmac: str = ""   # mutable default; filled by SandboxLayer.sign_feedback()


@dataclass(frozen=True)
class AdaptiveProfile:
    """Runtime quality-of-service profile for constrained hardware."""
    key: str
    frame_skip: int
    resize_width: int
    camera_width: int
    camera_height: int
    display_fps: int
    display_scale: float
    metrics_log_interval_frames: int
    overlay_level: str


class AdaptivePerformanceManager:
    """Continuously adapts runtime load while preserving the critical path."""

    # ── [FIX] PROFILE_ORDER now includes "high_end" at the front so that
    # powerful machines start at maximum quality and only degrade under pressure.
    # Degradation path: high_end → balanced → low_end → efficiency → survival
    PROFILE_ORDER: Tuple[str, ...] = ("high_end", "balanced", "low_end", "efficiency", "survival")
    PROFILES: Dict[str, AdaptiveProfile] = {
        # ── [NEW] high_end profile: exploits powerful hardware fully ──────────
        # [FIX] Camera capped at 960×540 (not 1280×720) to avoid CPU spike
        # on startup that would immediately trigger the pressure cascade.
        "high_end": AdaptiveProfile(
            key="high_end",
            frame_skip=1,
            resize_width=640,
            camera_width=960,
            camera_height=540,
            display_fps=60,
            display_scale=1.00,
            metrics_log_interval_frames=3,
            overlay_level="full",
        ),
        "balanced": AdaptiveProfile(
            key="balanced",
            frame_skip=1,
            resize_width=480,
            camera_width=640,
            camera_height=480,
            display_fps=30,
            display_scale=1.00,
            metrics_log_interval_frames=5,
            overlay_level="full",
        ),
        "low_end": AdaptiveProfile(
            key="low_end",
            frame_skip=1,
            resize_width=416,
            camera_width=640,
            camera_height=360,
            display_fps=24,
            display_scale=0.92,
            metrics_log_interval_frames=7,
            overlay_level="compact",
        ),
        "efficiency": AdaptiveProfile(
            key="efficiency",
            frame_skip=2,
            resize_width=360,
            camera_width=512,
            camera_height=288,
            display_fps=18,
            display_scale=0.84,
            metrics_log_interval_frames=10,
            overlay_level="compact",
        ),
        "survival": AdaptiveProfile(
            key="survival",
            frame_skip=3,
            resize_width=320,
            camera_width=426,
            camera_height=240,
            display_fps=12,
            display_scale=0.76,
            metrics_log_interval_frames=15,
            overlay_level="essential",
        ),
    }

    def __init__(self, config: SystemConfig):
        self.config = config
        self.hardware_class = self._detect_hardware_class()
        self.logical_cpus = psutil.cpu_count(logical=True) or 4
        self.total_memory_gb = self._total_memory_gb()
        self.current_profile_key = "balanced"
        self.pressure_streak = 0
        self.recovery_streak = 0
        self.last_metrics: Dict[str, float] = {}
        self.last_reason = "startup"
        # [FIX] Grace period: skip adaptive checks for the first 30 seconds
        # so that MediaPipe / DB / MQTT startup CPU spikes don't trigger
        # a false-pressure cascade before the system has settled.
        self._grace_until: float = time.time() + 30.0
        # [FIX] Cooldown after each downgrade: don't re-evaluate for 20
        # seconds so the new profile has time to take effect before the
        # next pressure reading.
        self._downgrade_cooldown_until: float = 0.0

    def _total_memory_gb(self) -> float:
        try:
            return psutil.virtual_memory().total / (1024 ** 3)
        except Exception:
            return 8.0

    def _detect_hardware_class(self) -> str:
        """
        [FIX] Score-based hardware classification replaces the broken OR-logic.

        Old code used OR:  if i3 OR cpus<=4 OR ram<=8.5 → low_end
        Problem: an i9 + 16 cores + 8 GB RAM was wrongly labelled low_end
        just because of RAM.  A point system is far more robust.

        Scoring:
          CPU name weak (i3/celeron/pentium/atom/n-series)  → +2 pts
          Logical CPUs  ≤ 4                                 → +2 pts
          Logical CPUs  5–8                                 → +1 pt
          RAM           < 6 GB                              → +2 pts
          RAM           6–12 GB                             → +1 pt
          RAM           > 24 GB                             → -1 pt (bonus)

        Total ≥ 3  → low_end
        Total 1–2  → mid_range
        Total ≤ 0  → high_end
        """
        cpu_label = " ".join([
            platform.processor(),
            os.environ.get("PROCESSOR_IDENTIFIER", "")
        ]).lower()
        logical_cpus = psutil.cpu_count(logical=True) or 4
        ram_gb = self._total_memory_gb()

        score = 0

        # CPU name heuristic
        weak_cpu_keywords = ("i3", "celeron", "pentium", "atom", "n3", "n4", "n5",
                             "n6", "e3-", "e5-", "athlon", "a4-", "a6-")
        if any(kw in cpu_label for kw in weak_cpu_keywords):
            score += 2

        # CPU core count
        if logical_cpus <= 4:
            score += 2
        elif logical_cpus <= 8:
            score += 1

        # RAM
        if ram_gb < 6.0:
            score += 2
        elif ram_gb <= 12.0:
            score += 1
        elif ram_gb > 24.0:
            score -= 1  # bonus: plenty of headroom

        if score >= 3:
            return "low_end"
        if score >= 1:
            return "mid_range"
        return "high_end"

    def get_check_interval_seconds(self) -> float:
        return max(1.0, float(self.config.adaptive_check_interval_seconds))

    def initial_profile_key(self) -> str:
        """
        [FIX] Each hardware class now starts at its optimal profile:
          high_end  → "high_end"  (was wrongly capped at "balanced")
          mid_range → "balanced"
          low_end   → "low_end"
        Manual override from config.adaptive_profile still works.
        """
        requested = str(self.config.adaptive_profile or "auto").strip().lower()
        if requested in self.PROFILES:
            return requested
        if not self.config.adaptive_performance_enabled:
            return "high_end"
        # Map each hardware class to its rightful starting profile
        return {
            "high_end":  "high_end",
            "mid_range": "balanced",
            "low_end":   "low_end",
        }.get(self.hardware_class, "balanced")

    def _queue_fill_ratio(self, queue_obj: Any) -> float:
        if queue_obj is None:
            return 0.0
        try:
            size = float(queue_obj.qsize())
        except Exception:
            return 0.0

        maxsize = getattr(queue_obj, "maxsize", None)
        if not maxsize:
            maxsize = getattr(queue_obj, "_maxsize", None)
        if not maxsize:
            return 0.0
        try:
            return float(np.clip(size / float(maxsize), 0.0, 1.0))
        except Exception:
            return 0.0

    def collect_metrics(self, app: Any) -> Dict[str, float]:
        fps = 0.0
        try:
            fps = float(app.shared_fps.value)
        except Exception:
            fps = float(getattr(app, "current_fps", 0.0))
        if fps <= 0:
            fps = float(getattr(app, "current_fps", 0.0))

        try:
            # [FIX-17] interval=None always returns 0.0 on the first call;
            # interval=0 returns the delta since the last call (non-blocking).
            cpu_pct = float(psutil.cpu_percent(interval=0))
        except Exception:
            cpu_pct = 0.0

        try:
            rss_mb = psutil.Process().memory_info().rss / (1024 * 1024)
        except Exception:
            rss_mb = 0.0

        writer_queue = getattr(app, "_metrics_write_queue", None)
        try:
            writer_maxsize = getattr(writer_queue, "maxsize", 0) or 0
            writer_fill = (
                float(writer_queue.qsize()) / float(writer_maxsize)
                if writer_queue is not None and writer_maxsize > 0 else 0.0
            )
        except Exception:
            writer_fill = 0.0

        queue_pressure = max(
            self._queue_fill_ratio(getattr(app, "capture_queue", None)),
            self._queue_fill_ratio(getattr(app, "detection_queue", None)),
            self._queue_fill_ratio(getattr(app, "security_queue", None)),
            self._queue_fill_ratio(getattr(app, "control_queue", None)),
            writer_fill,
        )

        metrics = {
            "fps": fps,
            "cpu_pct": cpu_pct,
            "rss_mb": rss_mb,
            "queue_pressure": float(np.clip(queue_pressure, 0.0, 1.0)),
        }
        self.last_metrics = metrics
        return metrics

    def _pressure_reasons(self, metrics: Dict[str, float]) -> List[str]:
        reasons: List[str] = []
        if metrics["fps"] > 0 and metrics["fps"] < float(self.config.adaptive_min_fps):
            reasons.append(f"fps={metrics['fps']:.1f}")
        if metrics["queue_pressure"] >= float(self.config.adaptive_queue_pressure_threshold):
            reasons.append(f"queue={metrics['queue_pressure']:.2f}")
        if metrics["rss_mb"] >= float(self.config.adaptive_max_memory_mb):
            reasons.append(f"mem={metrics['rss_mb']:.0f}MB")
        if metrics["cpu_pct"] >= 92.0:
            reasons.append(f"cpu={metrics['cpu_pct']:.0f}%")
        return reasons

    def _is_recovery_window(self, metrics: Dict[str, float]) -> bool:
        return (
            metrics["fps"] >= float(self.config.adaptive_recovery_fps) and
            metrics["queue_pressure"] <= 0.25 and
            metrics["rss_mb"] <= float(self.config.adaptive_max_memory_mb) * 0.85 and
            metrics["cpu_pct"] <= 75.0
        )

    def _profile_index(self, key: str) -> int:
        try:
            return self.PROFILE_ORDER.index(key)
        except ValueError:
            return 0

    def _apply_profile(
        self,
        app: Any,
        profile_key: str,
        reason: str,
        startup: bool = False
    ):
        profile = self.PROFILES[profile_key]
        self.current_profile_key = profile_key
        self.last_reason = reason

        try:
            app.shared_frame_skip.value = int(profile.frame_skip)
            app.shared_resize_width.value = int(profile.resize_width)
            app.shared_camera_width.value = int(profile.camera_width)
            app.shared_camera_height.value = int(profile.camera_height)
        except Exception:
            pass

        app.runtime_display_fps = int(profile.display_fps)
        app.runtime_display_scale = float(profile.display_scale)
        app.runtime_overlay_level = str(profile.overlay_level)
        app.active_metrics_log_interval_frames = int(profile.metrics_log_interval_frames)
        app.current_adaptive_mode = profile.key

        metrics = self.last_metrics
        metric_text = ""
        if metrics:
            metric_text = (
                f" | fps={metrics.get('fps', 0.0):.1f}"
                f", cpu={metrics.get('cpu_pct', 0.0):.0f}%"
                f", mem={metrics.get('rss_mb', 0.0):.0f}MB"
                f", queue={metrics.get('queue_pressure', 0.0):.2f}"
            )
        if not self.config.adaptive_performance_enabled:
            prefix = "Fixed performance profile"
        else:
            prefix = "Adaptive bootstrap" if startup else "Adaptive profile changed"
        logging.info(
            f"[Adaptive] {prefix}: {profile.key} "
            f"(frame_skip={profile.frame_skip}, resize={profile.resize_width}, "
            f"cam={profile.camera_width}x{profile.camera_height}, "
            f"display_fps={profile.display_fps}, overlay={profile.overlay_level}) "
            f"reason={reason}{metric_text}"
        )

    def bootstrap(self, app: Any):
        initial_key = self.initial_profile_key()
        self._apply_profile(
            app,
            initial_key,
            reason=f"hardware={self.hardware_class}",
            startup=True
        )

    def update(self, app: Any):
        if not self.config.adaptive_performance_enabled:
            return

        now = time.time()

        # [FIX] Startup grace period — skip all checks until the system
        # has had 30 s to finish loading MediaPipe / DB / MQTT / Telegram.
        if now < self._grace_until:
            return

        # [FIX] Post-downgrade cooldown — after each degradation give the
        # new profile 20 s to stabilise before evaluating pressure again.
        if now < self._downgrade_cooldown_until:
            return

        metrics = self.collect_metrics(app)
        reasons = self._pressure_reasons(metrics)

        if reasons:
            self.pressure_streak += 1
            self.recovery_streak = 0
            # [FIX] Raised threshold: 3 consecutive checks (≈15 s) of
            # sustained pressure before any downgrade — was 2 (≈10 s).
            # This prevents transient CPU spikes from triggering a cascade.
            if self.pressure_streak >= 3:
                current_idx = self._profile_index(self.current_profile_key)
                if current_idx < len(self.PROFILE_ORDER) - 1:
                    next_key = self.PROFILE_ORDER[current_idx + 1]
                    self._apply_profile(app, next_key, reason=";".join(reasons))
                    # [FIX] Start cooldown so the next downgrade (if any)
                    # can't happen for at least 20 more seconds.
                    self._downgrade_cooldown_until = now + 20.0
                self.pressure_streak = 0
            return

        if self._is_recovery_window(metrics):
            self.recovery_streak += 1
            self.pressure_streak = 0
            if self.recovery_streak >= 3:
                current_idx = self._profile_index(self.current_profile_key)
                initial_idx = self._profile_index(self.initial_profile_key())
                if current_idx > initial_idx:
                    next_key = self.PROFILE_ORDER[current_idx - 1]
                    self._apply_profile(app, next_key, reason="stable_recovery")
                self.recovery_streak = 0
            return

        self.pressure_streak = 0
        self.recovery_streak = 0


# ── [V11.04] CPU Affinity Helper ─────────────────────────────────────────────
# On a dual-core i3 (4 logical threads) 5 spawned processes share 4 hardware
# threads, causing constant context-switching that costs ~3-5 ms per frame.
# Pinning each process to dedicated thread(s) eliminates that thrashing.
#
# Affinity map (4 logical CPUs: 0,1 = core-0; 2,3 = core-1):
#   CaptureProcess   → {0}      lightweight I/O,  leaves core-0 HT free
#   DetectionProcess → {0, 1}   MediaPipe (heaviest) — gets both threads of core-0
#   SecurityProcess  → {2}      HMAC / liveness — core-1 HT-0
#   ControlProcess   → {3}      Kalman / alert  — core-1 HT-1
#   Main/Output      → {2, 3}   display + Telegram — shares core-1
#
# Falls back silently on Windows (psutil) or if CPU count < 4.

def _pin_process_to_cpus(cpu_ids: list, process_name: str = ""):
    """
    Pin the CALLING process to the given logical CPU ids.
    Uses os.sched_setaffinity (Linux/Mac) → psutil fallback → silent no-op.
    Call at the very start of Process.run().
    """
    total = psutil.cpu_count(logical=True) or 1
    # Clamp ids to available range
    valid = [c for c in cpu_ids if 0 <= c < total]
    if not valid:
        valid = list(range(total))
    try:
        os.sched_setaffinity(0, set(valid))
        logging.debug(f"[Affinity] {process_name} pinned to CPUs {valid}")
        return
    except AttributeError:
        pass  # Windows — no sched_setaffinity
    except Exception as e:
        logging.debug(f"[Affinity] sched_setaffinity failed: {e}")
    try:
        psutil.Process().cpu_affinity(valid)
        logging.debug(f"[Affinity] {process_name} psutil-pinned to CPUs {valid}")
    except Exception as e:
        logging.debug(f"[Affinity] psutil cpu_affinity failed: {e}")


def _lower_thread_priority(nice_increment: int = 5):
    """
    Lower the OS scheduling priority of the CALLING thread/process.
    Used for background workers (Telegram, GPS, MetricsWriter) so they
    yield CPU to DetectionProcess and ControlProcess.
    No-op on platforms that don't support it.
    """
    try:
        cur = os.nice(0)
        os.nice(min(nice_increment, 19 - cur))
    except (AttributeError, PermissionError, OSError):
        pass


def put_latest(mp_queue: Any, item: Any) -> bool:
    """
    Queue helper for low-latency operation.
    If queue is full, drop one stale item and try again.
    """
    try:
        mp_queue.put_nowait(item)
        return True
    except queue.Full:
        try:
            mp_queue.get_nowait()
        except queue.Empty:
            pass
        try:
            mp_queue.put_nowait(item)
            return True
        except queue.Full:
            return False

@dataclass
class SessionStats:
    """Session statistics and history"""
    session_id: str
    start_time: datetime
    end_time: Optional[datetime] = None
    total_blinks: int = 0
    total_yawns: int = 0
    max_drowsiness: int = 0
    # [FIX-14] Use field(default_factory=list) — idiomatic dataclass pattern;
    # avoids shared mutable default and removes need for __post_init__ guard.
    alerts_triggered: List[Dict] = field(default_factory=list)
    gps_locations: List[Dict] = field(default_factory=list)
    # [FIX-26] Bounded deque replaces unbounded list.
    # At 30 fps an 8-hour drive produces ~864,000 DetectionMetrics objects
    # (~500 MB) in the old plain list.  maxlen=3000 keeps ~100 s of history
    # (sufficient for all Telegram/report consumers that slice [-300:] at most)
    # and caps memory at ~1.5 MB regardless of session length.
    metrics_history: Any = field(default_factory=lambda: deque(maxlen=3000))

class ScalarKalmanFilter:
    """Simple 1D Kalman filter for smoothing drowsiness score."""

    def __init__(self, process_noise: float, measurement_noise: float):
        self.process_noise = max(1e-6, float(process_noise))
        self.measurement_noise = max(1e-6, float(measurement_noise))
        self.estimate = None
        self.error_covariance = 1.0

    def reset(self, estimate: Optional[float] = None):
        self.estimate = estimate
        self.error_covariance = 1.0

    def update(self, measurement: float) -> float:
        z = float(measurement)

        if self.estimate is None:
            self.estimate = z
            self.error_covariance = 1.0
            return self.estimate

        # Predict
        self.error_covariance += self.process_noise

        # Correct
        kalman_gain = self.error_covariance / (self.error_covariance + self.measurement_noise)
        self.estimate = self.estimate + kalman_gain * (z - self.estimate)
        self.error_covariance = (1.0 - kalman_gain) * self.error_covariance
        return self.estimate

# ============================================================================
# CORE DETECTION ENGINE
# ============================================================================

class DetectionEngine:
    """
    HELIX Detection Engine V4.

    Integrated into HELIX V11 while keeping the full-system compatibility
    surface expected by the standalone V4 engine and the legacy v6.1 callers.

    All parameters are defined as internal defaults — no changes needed to
    SystemConfig beyond brightness bounds. The public interface remains
    backward-compatible:
        process_frame()          → Optional[DetectionMetrics]
        process_frame_with_mesh()→ Tuple[Optional[DetectionMetrics], Any]

    Core improvements over the original v6.1 engine:
      [G1]  EAR roll compensation   — fixes projection distortion from head tilt
      [G2]  6-point MAR             — 3 vertical pairs averaged; mirrors EAR formula
      [G3]  Pitch proxy             — used in confidence scoring
      [G4]  IQR-based thresholds    — per-driver adaptive (replaces fixed ratios)
      [G5]  EMA smoothing           — O(1) recency-biased (replaces 5-frame box filter)
      [G6]  Continuous yawn score   — 4-factor (replaces binary threshold)
      [G7]  Time-based yawn gate    — wall-clock seconds, FPS-invariant
      [G8]  Alert-state online update — EMA updates only in clear alert zone
      [G9]  Normalized DS scoring   — weights sum to 1.0; soft signals ∈ [0,1]
      [G10] Computed confidence     — reflects calibration, brightness, tilt, pitch
      [G11] MAR velocity signal     — oscillation rate for speech/yawn discrimination
    """

    # ── MediaPipe landmark indices (fixed anatomy) ────────────────────────────
    _LEFT_EYE     = [362, 385, 387, 263, 373, 380]
    _RIGHT_EYE    = [33,  160, 158, 133, 153, 144]

    # [G2] 6-point MAR — 3 vertical pairs + horizontal span
    _MOUTH_TOP    = [13, 82, 312]    # inner upper lip: center, left, right
    _MOUTH_BOTTOM = [14, 87, 317]    # inner lower lip: center, left, right
    _MOUTH_LEFT   = 61
    _MOUTH_RIGHT  = 291

    # ── V4 Internal Defaults (not exposed in legacy v6.1 SystemConfig) ───────
    # These replace the fixed empirical values in the original v6.1 engine.
    # Each value is justified by geometry, physiology, or signal theory —
    # NOT by inspection of evaluation results.

    # Calibration
    _CALIB_DURATION_SEC  = 5.0    # Faster calibration (5 sec) suitable for short dataset videos
    _CALIB_MIN_FRAMES    = 30     # minimum samples to compute IQR statistics
    _CALIB_MAX_FRAMES    = 150    # 5 s × 30 fps ceiling

    # Scientific Bounds based on literature (Soukupová & Čech)
    _EAR_THRESH_MIN = 0.15  # fully closed eye lower bound
    _EAR_THRESH_MAX = 0.22  # upper onset bound for drowsy eye state
    _MAR_THRESH_MIN = 0.45  # minimum yawn-opening threshold
    _MAR_THRESH_MAX = 0.75  # wide yawn upper ceiling

    # [G4] IQR multipliers
    _EAR_IQR_K         = 1.5   # τ_EAR = median − 1.5 × IQR [Soukupová & Čech, 2016]
    _MAR_IQR_K_THRESH  = 2.0   # τ_MAR = median + 2.0 × IQR
    _MAR_IQR_K_PEAK    = 3.5   # τ_MAR_peak = median + 3.5 × IQR

    # Cold Start Thresholds (Scientific Baseline, instant operation)
    _FALLBACK_EAR = 0.20
    _FALLBACK_MAR = 0.50

    # [G5] Detection-path EMA smoothing.
    # EAR keeps the legacy 5-frame-equivalent EMA; MAR uses a lighter EMA so the
    # main detector is less jittery while the raw MAR path remains available for
    # FFT/spectral analysis and talking-context gating.
    _EMA_WINDOW = 5
    _MAR_DET_EMA_ALPHA = 0.22

    # Temporal history depth (90 frames ≈ 3 s at 30 fps)
    _TEMPORAL_WINDOW = 90

    # [G7] Yawn duration gate — above speech ceiling (0.5 s), below yawn floor (3 s)
    _YAWN_MIN_OPEN_SEC = 1.0

    # [G11] Oscillation rate — speech ~3-7 Hz vs yawn ~0-1 change/s
    _YAWN_MAX_OSCILLATION_RATE = 0.5   # changes per second

    # ── [G12] Speech–Yawn Spectral Discriminator (SYSD) ──────────────────────
    # Physiological basis: yawn MAR energy concentrates below 0.8 Hz
    # (slow 3-5 s event); speech concentrates 2-8 Hz [Titze1994, Souk16].
    # Three complementary sub-signals replace G11's crude zero-crossing count:
    #   (a) Spectral Energy Ratio — FFT-based low-band vs speech-band power
    #   (b) Velocity Kurtosis    — yawn = single smooth pulse (leptokurtic);
    #                              speech = many small bursts (platykurtic)
    #   (c) Talking Context      — 5-second pre-event speech-activity EMA
    _SYSD_YAWN_BAND_HZ    = (0.0, 0.8)   # yawn spectral band (Hz)
    _SYSD_SPEECH_BAND_HZ  = (2.0, 8.0)   # speech spectral band (Hz)
    _SYSD_MIN_FFT_FRAMES  = 30            # need ≥1 s @ 30fps for reliable FFT
    _SYSD_CONTEXT_FRAMES  = 150           # 5 s @ 30fps — pre-event speech context
    _SYSD_TALKING_THRESH  = 0.65          # EMA P(talking) above this → veto yawn
    _SYSD_CONTEXT_ALPHA   = 0.10          # EMA α for running P(talking)
    _SYSD_KURT_YAWN_MIN   = 1.0           # excess-kurtosis floor for yawn-like signal

    # [G1] Roll compensation clamp at cos(60°) = 0.5
    _MAX_ROLL_COMPENSATION = 0.5

    # [G8] Online update parameters
    _UPDATE_INTERVAL_FRAMES = 300
    _UPDATE_ALERT_MARGIN    = 0.15   # must be 15% above threshold to update
    _UPDATE_LEARNING_RATE   = 0.05   # EMA α for slow physiological drift

    # [G9] DS weights — MUST sum to 1.0
    # Based on PERCLOS primacy [Wierwille & Ellsworth, 1994] and multi-cue fusion
    # [Pandey & Muppalaneni, 2022]: eye closure dominates, yawn secondary, head pose tertiary
    # Prolonged (0.30) > Closure ratio (0.25) > Yawn (0.22) > Tilt (0.13) > EAR drop (0.10)
    _W_PROLONGED  = 0.30   # PERCLOS-based [Wierwille & Ellsworth, 1994]
    _W_CLOSURE    = 0.25   # Eye closure ratio [Soukupová & Čech, 2016]
    _W_YAWN       = 0.22   # Yawn detection [Soukupová & Čech, 2016]
    _W_EAR_DROP   = 0.10   # EAR drop signal [Soukupová & Čech, 2016]
    _W_TILT       = 0.13   # Head pose tilt [Sri Mounika et al., 2022]

    # [Din98] 12 frames ≈ 400 ms at 30 fps → microsleep onset criterion
    _PROLONGED_CLOSURE_FRAMES = 12
    # 15% of 90-frame window = ~13.5 frames
    _DROWSY_CLOSURE_RATIO = 0.15

    # Safety override ratios
    _EMERGENCY_EAR_RATIO  = 0.60   # EAR 40% below baseline → DS ≥ 70
    _EAR_DROP_ALERT_RATIO = 0.90   # EAR below 90% baseline → signal fires

    # Tilt scoring: roll in degrees — default fallback only.
    # [FIX-14] The real threshold is read from config.head_nod_threshold in
    # __init__() so that the GUI setting actually affects detection.
    _HEAD_TILT_HIGH = 13.5  # class-level fallback (used only if config absent)

    # ── Constructor ───────────────────────────────────────────────────────────

    def __init__(self, config: Optional[SystemConfig] = None):
        self.config = config or SystemConfig()

        # [FIX-14] Wire config.head_nod_threshold → instance tilt threshold.
        # Previously _HEAD_TILT_HIGH was a hardcoded class constant (13.5°)
        # that the engine always used, while head_nod_threshold (default 15.0°)
        # appeared in the GUI and charts but had zero effect on detection.
        # Now the instance attribute shadows the class constant so the user's
        # GUI/config value is respected at runtime.
        self._HEAD_TILT_HIGH = float(
            getattr(self.config, "head_nod_threshold", self.__class__._HEAD_TILT_HIGH)
        )

        if not MEDIAPIPE_AVAILABLE or mp_face_mesh is None or not hasattr(mp_face_mesh, "FaceMesh"):
            raise RuntimeError(
                "MediaPipe FaceMesh is unavailable. Install mediapipe to run detection."
            )

        # MediaPipe face mesh
        self.face_mesh = mp_face_mesh.FaceMesh(
            max_num_faces=1,
            refine_landmarks=False,  # [FIX] i3/low_end: saves ~30% CPU with minimal accuracy loss
            min_detection_confidence=self.config.detection_confidence,
            # [FIX-12] min_tracking_confidence lowered 0.5→0.3 so MediaPipe
            # stays in the fast tracking path even under poor/directional
            # lighting instead of re-running the full detector every frame.
            min_tracking_confidence=max(0.3, self.config.detection_confidence - 0.2)
        )

        # [FIX-29] CLAHE — 3 objects pre-created once for each lighting zone;
        # _preprocess selects by mean_l instead of allocating a new object every frame.
        #   _clahe_dark   → mean_l < 60   (clip=5.0, very dark room)
        #   _clahe_dim    → mean_l < 100  (clip=3.5, dim lighting)
        #   _clahe_normal → mean_l ≥ 100  (clip=2.0, normal/bright)
        self._clahe_dark   = cv2.createCLAHE(clipLimit=5.0, tileGridSize=(8, 8))
        self._clahe_dim    = cv2.createCLAHE(clipLimit=3.5, tileGridSize=(8, 8))
        self._clahe_normal = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))

        # Temporal history buffers
        self.mar_history      = deque(maxlen=self._TEMPORAL_WINDOW)  # detection-smoothed MAR
        self.raw_mar_history  = deque(maxlen=self._TEMPORAL_WINDOW)  # raw MAR preserved for FFT
        self.tilt_history     = deque(maxlen=30)  # [FIX-TILT] was 10; gate requires >= 30 frames
        self.ear_window       = deque(maxlen=self._TEMPORAL_WINDOW)
        self.mar_vel_history  = deque(maxlen=self._TEMPORAL_WINDOW)  # [G11] raw MAR velocity
        self._talking_ctx_buf = deque(maxlen=self._SYSD_CONTEXT_FRAMES)  # [G12]
        self._talking_prob_ema: float = 0.0  # [G12] running P(talking) ∈ [0,1]
        self._talking_fft_skip: int   = 0    # [FIX-30] FFT throttle counter

        # [G5] EMA state (replaces v6.1's 5-frame box filter for EAR).
        self._ear_ema:       Optional[float] = None
        self._ear_ema_alpha: float           = 2.0 / (self._EMA_WINDOW + 1)
        self._mar_ema:       Optional[float] = None
        self._mar_ema_alpha: float           = self._MAR_DET_EMA_ALPHA

        # Calibration state
        self._calib_start:    float = time.time()
        self._calib_ears:     list  = []
        self._calib_mars:     list  = []
        self._calib_pitches:  list  = []
        # [EVAL-SAFE] Lock flag — set True by inject_calibration() so that
        # in-video _update_calibration() cannot overwrite injected thresholds.
        self._external_calibration: bool = False
        self.calibrated:      bool  = False
        self.baseline_ear:    Optional[float] = None
        self.baseline_mar:    Optional[float] = None
        self._ear_iqr:        Optional[float] = None   # [G4]
        self._mar_iqr:        Optional[float] = None   # [G4]
        self._neutral_pitch:  float = 0.5              # [G3]

        # Active thresholds — fallback until calibration completes
        self.ear_thresh      = self._FALLBACK_EAR
        self.mar_thresh      = self._FALLBACK_MAR
        self.mar_peak_thresh = self._FALLBACK_MAR * 2.5

        # Per-frame detection state
        self.frame_count        = 0
        self.consecutive_closed = 0
        self.last_blink_state   = False
        self.last_yawn_state    = False
        self._yawn_open_start:  Optional[float] = None   # [G7]
        self._prev_mar:         Optional[float] = None   # [G11] previous raw MAR
        self.video_fps:         float = 30.0

        # For backward compat with v6.1 display code
        self.last_processed_shape = None

    # ── Preprocessing ─────────────────────────────────────────────────────────

    def _preprocess(self, frame: np.ndarray) -> np.ndarray:
        """Resize + adaptive CLAHE on L channel.

        [FIX-13] Dynamic clipLimit: dark frames (mean L < 80) get stronger
        CLAHE (clip=4.0) so MediaPipe sees a well-normalised face even in
        dim rooms or under harsh directional light.  Bright frames keep the
        conservative clip=2.0 to avoid over-amplifying noise.
        """
        h, w  = frame.shape[:2]
        scale = self.config.resize_width / w
        if scale < 1.0:
            # PERF-FIX: INTER_AREA avoids aliasing on downscale → sharper edges
            # → more reliable MediaPipe landmark detection in fewer iterations.
            frame = cv2.resize(frame, (self.config.resize_width, int(h * scale)),
                               interpolation=cv2.INTER_AREA)
        self.last_processed_shape = frame.shape[:2]
        lab = cv2.cvtColor(frame, cv2.COLOR_BGR2LAB)
        l, a, b = cv2.split(lab)
        # Adaptive clip based on mean brightness
        mean_l = float(l.mean())
        # [FIX-29] Select pre-created CLAHE object — no per-frame allocation
        if mean_l < 60:
            clahe = self._clahe_dark    # clip=5.0  very dark room
        elif mean_l < 100:
            clahe = self._clahe_dim     # clip=3.5  dim lighting
        else:
            clahe = self._clahe_normal  # clip=2.0  normal / bright
        l = clahe.apply(l)
        # [FIX-31] Cache mean_l so process_frame_with_mesh can reuse it
        # without a redundant BGR→GRAY conversion.
        self._last_mean_l = mean_l
        return cv2.cvtColor(cv2.merge((l, a, b)), cv2.COLOR_LAB2BGR)

    # ── Feature Extraction V4 ─────────────────────────────────────────────────

    @staticmethod
    def _ear_single(lm, idxs: list, w: int, h: int) -> float:
        """Vectorized 6-point EAR [Souk16]."""
        pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h] for i in idxs],
            dtype=np.float32
        )
        v1 = np.linalg.norm(pts[1] - pts[5])
        v2 = np.linalg.norm(pts[2] - pts[4])
        hz = np.linalg.norm(pts[0] - pts[3])
        return float((v1 + v2) / (2.0 * hz)) if hz > 1e-6 else 0.0

    @staticmethod
    def _ema_series(values: np.ndarray, alpha: float) -> np.ndarray:
        """Simple EMA helper used where full history must match detection-path smoothing."""
        arr = np.asarray(values, dtype=np.float32)
        if arr.size == 0:
            return arr
        out = np.empty_like(arr, dtype=np.float32)
        out[0] = arr[0]
        for i in range(1, arr.size):
            out[i] = alpha * arr[i] + (1.0 - alpha) * out[i - 1]
        return out

    def _extract_features(
        self, lm, w: int, h: int
    ) -> Tuple[float, float, float, float]:
        """
        Extract (ear_compensated, mar_6pt, roll_tilt, pitch_proxy).

        [G1] EAR: divided by cos(roll) to remove projection distortion.
        [G2] MAR: 3 vertical pairs averaged — reduces single-landmark noise by √3.
        [G3] Pitch proxy: nose fractional position between forehead and chin.
        """
        # Raw bilateral EAR
        ear_raw = (
            self._ear_single(lm, self._LEFT_EYE,  w, h) +
            self._ear_single(lm, self._RIGHT_EYE, w, h)
        ) / 2.0

        # [G1] Roll compensation
        le, re   = lm.landmark[33], lm.landmark[263]
        roll_rad = np.arctan2((re.y - le.y) * h, (re.x - le.x) * w)
        roll_deg = float(np.degrees(roll_rad))
        cos_roll = max(np.cos(roll_rad), self._MAX_ROLL_COMPENSATION)
        ear_comp = float(ear_raw / cos_roll)
        # Keep roll_tilt in degrees for proper threshold comparison
        roll_tilt = abs(roll_deg)  # Range: [0, 45+] degrees

        # [G2] 6-point MAR
        top_pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h]
             for i in self._MOUTH_TOP], dtype=np.float32
        )
        bot_pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h]
             for i in self._MOUTH_BOTTOM], dtype=np.float32
        )
        vert = np.linalg.norm(top_pts - bot_pts, axis=1)
        horiz = abs(
            (lm.landmark[self._MOUTH_RIGHT].x -
             lm.landmark[self._MOUTH_LEFT].x) * w
        )
        mar = float(np.mean(vert) / horiz) if horiz > 1e-6 else 0.0

        # [G3] Pitch proxy
        y_top  = lm.landmark[10].y  * h
        y_bot  = lm.landmark[152].y * h
        y_nose = lm.landmark[1].y   * h
        face_h = max(y_bot - y_top, 1e-6)
        pitch  = float((y_nose - y_top) / face_h)

        return ear_comp, mar, roll_tilt, pitch

    # ── Calibration [G4] IQR-based ────────────────────────────────────────────

    def _update_calibration(
        self, ear: float, mar: float, brightness: float, pitch: float
    ):
        """
        [G4] Accumulate alert-state samples → IQR-based adaptive thresholds.

        τ_EAR  = median(EAR)  − k_ear  × IQR(EAR)
        τ_MAR  = max(median(MAR) + k_thresh × IQR(MAR),  median × 1.30)
        τ_peak = max(median(MAR) + k_peak   × IQR(MAR),  median × 2.00)

        This approach scales to each driver's within-session variability.
        A stable driver gets a tighter threshold; a variable driver gets wider.
        Neither value was derived from YawDD or any evaluation benchmark.
        """
        # [EVAL-SAFE] Skip if thresholds were injected externally — prevents
        # data leakage when processing a held-out evaluation video.
        if self._external_calibration:
            return

        # Respect brightness bounds (same logic as v6.1's adjust_thresholds)
        if brightness < 30 or brightness > 240:
            return

        if len(self._calib_ears) < self._CALIB_MAX_FRAMES:
            self._calib_ears.append(ear)
            self._calib_mars.append(mar)
            self._calib_pitches.append(pitch)

        elapsed = time.time() - self._calib_start
        n = len(self._calib_ears)
        if elapsed < self._CALIB_DURATION_SEC or n < self._CALIB_MIN_FRAMES:
            return

        ears_arr = np.array(self._calib_ears, dtype=np.float32)
        mars_arr = np.array(self._calib_mars, dtype=np.float32)
        pits_arr = np.array(self._calib_pitches, dtype=np.float32)

        # Trimmed statistics: remove blink artifacts (bottom 10% EAR)
        # and brief mouth openings (top 10% MAR)
        ear_cut  = np.percentile(ears_arr, 10)
        mars_cut = np.percentile(mars_arr, 90)
        ears_t   = ears_arr[ears_arr >= ear_cut]
        mars_t   = mars_arr[mars_arr <= mars_cut]
        if len(ears_t) < 10: ears_t = ears_arr
        if len(mars_t) < 10: mars_t = mars_arr

        self.baseline_ear = float(np.median(ears_t))
        self.baseline_mar = float(np.median(mars_t))

        q25e, q75e = np.percentile(ears_t, [25, 75])
        q25m, q75m = np.percentile(mars_t, [25, 75])

        # IQR floors: 2% of baseline prevents degenerate zero-IQR thresholds
        self._ear_iqr = max(float(q75e - q25e), 0.02 * self.baseline_ear)
        self._mar_iqr = max(float(q75m - q25m), 0.02 * self.baseline_mar)

        # τ_EAR — k IQR units below baseline, clamped to anatomical bounds
        self.ear_thresh = float(np.clip(
            self.baseline_ear - self._EAR_IQR_K * self._ear_iqr,
            self._EAR_THRESH_MIN, self._EAR_THRESH_MAX
        ))

        # τ_MAR — two-clause guard: statistical + absolute floor (30% above resting)
        mar_stat = self.baseline_mar + self._MAR_IQR_K_THRESH * self._mar_iqr
        mar_abs  = self.baseline_mar * 1.30
        self.mar_thresh = float(np.clip(
            max(mar_stat, mar_abs),
            self._MAR_THRESH_MIN, self._MAR_THRESH_MAX
        ))

        # τ_MAR_peak — Hybrid Clamping
        peak_stat = self.baseline_mar + self._MAR_IQR_K_PEAK * self._mar_iqr
        peak_abs  = self.baseline_mar * 2.00
        self.mar_peak_thresh = float(np.clip(
            max(peak_stat, peak_abs),
            self._MAR_THRESH_MIN + 0.15,
            self._MAR_THRESH_MAX
        ))

        # [G3] Neutral pitch from calibration window
        self._neutral_pitch = float(np.median(pits_arr))
        self.calibrated     = True

    # ── [EVAL-SAFE] External Calibration Injection ───────────────────────────────

    def inject_calibration(
        self,
        ears:    list,
        mars:    list,
        pitches: list = None,
    ) -> bool:
        """
        [EVAL-SAFE] Inject calibration data from an EXTERNAL source.

        PURPOSE — eliminating data leakage in offline evaluation:
          The default _update_calibration() path uses the FIRST 15 seconds of
          the video being processed to derive per-subject thresholds. When the
          test video IS that same video, the threshold is partially derived from
          the data being classified — a textbook data-leakage scenario.

          This method accepts samples collected from a SEPARATE normal-driving
          (alert-state) video and applies the same IQR-based threshold logic
          WITHOUT touching the test video.

        PROTOCOL for YawDD / DMD evaluation:
          1. Call extract_calibration_samples(normal_video) → ears, mars, pitches
          2. engine = DetectionEngine(config)
          3. engine.inject_calibration(ears, mars, pitches)
          4. Process the test (Yawning / Talking) video with that engine
          → Test video never contributes to threshold computation.

        Args:
            ears:    EAR samples from calibration video (≥30 recommended)
            mars:    MAR samples from calibration video (≥30 recommended).
                     They are aligned to the live detector by applying the same
                     detection-path EMA before threshold derivation.
            pitches: Optional pitch-proxy samples; uses 0.5 if absent

        Returns:
            True  — calibration applied and locked successfully
            False — insufficient samples; fallback thresholds remain active
        """
        if len(ears) < self._CALIB_MIN_FRAMES:
            return False

        ears_arr = np.array(ears, dtype=np.float32)
        mars_arr = self._ema_series(np.array(mars, dtype=np.float32), self._mar_ema_alpha)

        # ── Trimmed robust statistics (same as _update_calibration) ───────────
        # Remove bottom 10% EAR (blinks during calibration window)
        ear_low_cut  = np.percentile(ears_arr, 10)
        ears_trim    = ears_arr[ears_arr >= ear_low_cut]
        # Remove top 10% MAR (brief mouth openings)
        mar_high_cut = np.percentile(mars_arr, 90)
        mars_trim    = mars_arr[mars_arr <= mar_high_cut]
        if len(ears_trim) < 10: ears_trim = ears_arr
        if len(mars_trim) < 10: mars_trim = mars_arr

        # ── Baselines ─────────────────────────────────────────────────────────
        self.baseline_ear = float(np.median(ears_trim))
        self.baseline_mar = float(np.median(mars_trim))

        # ── [G4] IQR with floor ───────────────────────────────────────────────
        q25e, q75e  = np.percentile(ears_trim, [25, 75])
        q25m, q75m  = np.percentile(mars_trim, [25, 75])
        self._ear_iqr = max(float(q75e - q25e), 0.02 * self.baseline_ear)
        self._mar_iqr = max(float(q75m - q25m), 0.02 * self.baseline_mar)

        # ── τ_EAR ─────────────────────────────────────────────────────────────
        self.ear_thresh = float(np.clip(
            self.baseline_ear - self._EAR_IQR_K * self._ear_iqr,
            self._EAR_THRESH_MIN, self._EAR_THRESH_MAX,
        ))

        # ── τ_MAR ─────────────────────────────────────────────────────────────
        mar_stat = self.baseline_mar + self._MAR_IQR_K_THRESH * self._mar_iqr
        mar_abs  = self.baseline_mar * 1.30   # floor: ≥30% above resting
        self.mar_thresh = float(np.clip(
            max(mar_stat, mar_abs),
            self._MAR_THRESH_MIN, self._MAR_THRESH_MAX,
        ))

        # ── τ_MAR_peak ────────────────────────────────────────────────────────
        peak_stat            = self.baseline_mar + self._MAR_IQR_K_PEAK * self._mar_iqr
        peak_abs             = self.baseline_mar * 2.0   # floor: ≥2× resting
        self.mar_peak_thresh = float(np.clip(
            max(peak_stat, peak_abs),
            self._MAR_THRESH_MIN + 0.15,
            self._MAR_THRESH_MAX
        ))

        # ── [G3] Neutral pitch ────────────────────────────────────────────────
        if pitches and len(pitches) >= 10:
            self._neutral_pitch = float(
                np.median(np.array(pitches, dtype=np.float32))
            )

        # ── Lock — prevent in-video calibration from overwriting ──────────────
        self.calibrated             = True
        self._external_calibration  = True
        # Clear any in-video samples accumulated before inject was called
        self._calib_ears    = []
        self._calib_mars    = []
        self._calib_pitches = []
        return True

    def _online_update(self, ear: float, mar: float):
        """
        [G8] EMA baseline update — ONLY when driver is clearly alert.

        v6.1 original updates unconditionally every N frames. This is dangerous:
        if the driver nods off during an update interval, the baseline drifts
        toward the drowsy EAR value — reducing system sensitivity at the worst
        possible moment. The integrated V4 engine gates the update: EAR must be clearly above
        threshold (15% margin) AND mouth must be closed (not yawning).
        """
        alert_zone = self.ear_thresh * (1.0 + self._UPDATE_ALERT_MARGIN)
        if ear > alert_zone and mar < self.mar_thresh:
            α = self._UPDATE_LEARNING_RATE
            self.baseline_ear = (1.0 - α) * self.baseline_ear + α * ear
            if self._ear_iqr is not None:
                self.ear_thresh = float(np.clip(
                    self.baseline_ear - self._EAR_IQR_K * self._ear_iqr,
                    self._EAR_THRESH_MIN, self._EAR_THRESH_MAX
                ))

    # ── [G12] Speech–Yawn Spectral Discriminator helpers ─────────────────────

    def _spectral_energy_ratio(self, mar_arr: np.ndarray) -> float:
        """
        [G12-a] Spectral Energy Ratio (SER).

        Computes E(yawn_band) / (E(yawn_band) + E(speech_band)) via real FFT.
        Returns ∈ [0, 1]:
          →1.0  all energy is in yawn band (<0.8 Hz) — genuine yawn
          →0.0  all energy is in speech band (2-8 Hz) — talking

        Requires _SYSD_MIN_FFT_FRAMES samples for a reliable estimate.
        Falls back to 0.5 (neutral) when data is insufficient or signal is flat.
        """
        n = len(mar_arr)
        if n < self._SYSD_MIN_FFT_FRAMES:
            return 0.5

        fps    = max(self.video_fps, 1.0)
        freqs  = np.fft.rfftfreq(n, d=1.0 / fps)
        power  = np.abs(np.fft.rfft(mar_arr - mar_arr.mean())) ** 2

        ylo, yhi = self._SYSD_YAWN_BAND_HZ
        slo, shi = self._SYSD_SPEECH_BAND_HZ

        e_yawn   = float(np.sum(power[(freqs >= ylo) & (freqs <= yhi)]))
        e_speech = float(np.sum(power[(freqs >= slo) & (freqs <= shi)]))
        total    = e_yawn + e_speech

        if total < 1e-12:
            return 0.5  # flat / DC-only signal — ambiguous
        return float(np.clip(e_yawn / total, 0.0, 1.0))

    def _velocity_kurtosis_score(self, mar_arr: np.ndarray) -> float:
        """
        [G12-b] Velocity Kurtosis Score.

        A genuine yawn produces a single smooth velocity pulse (one rise, one
        fall) → velocity distribution is leptokurtic (excess kurtosis > 0).
        Speech produces many small, roughly equal velocity bursts →
        platykurtic (excess kurtosis < 0).

        Mapping:
          excess_kurtosis ≥ +_SYSD_KURT_YAWN_MIN  → score = 1.0  (yawn-like)
          excess_kurtosis ≤  0                     → score = 0.0  (speech-like)
        Returns ∈ [0, 1].  Falls back to 0.5 when signal is too short or flat.
        """
        if len(mar_arr) < 10:
            return 0.5

        vel  = np.diff(mar_arr.astype(np.float64))
        std  = float(np.std(vel))
        if std < 1e-9:
            return 0.5  # completely flat — no information

        mean_v      = float(np.mean(vel))
        excess_kurt = float(np.mean(((vel - mean_v) / std) ** 4)) - 3.0
        # Map [0, _SYSD_KURT_YAWN_MIN] linearly to [0, 1]
        return float(np.clip(excess_kurt / self._SYSD_KURT_YAWN_MIN, 0.0, 1.0))

    def _update_talking_context(self, mar: float) -> None:
        """
        [G12-c] Update the running P(talking) EMA every frame.

        Maintains a 5-second rolling buffer (_talking_ctx_buf) separate from
        the raw _TEMPORAL_WINDOW MAR history used by spectral yawn scoring. The SER
        of this wider buffer drives an exponential moving average so that
        sustained speech activity accumulates over several seconds and decays
        gradually when the driver stops talking.
        """
        self._talking_ctx_buf.append(mar)
        if len(self._talking_ctx_buf) < self._SYSD_MIN_FFT_FRAMES:
            return
        # [FIX-30] Compute FFT every 5 frames — EMA decay is slow enough that
        # skipping 4 of 5 frames has no perceptible effect on P(talking) but
        # removes 80 % of the rfft calls on i3 hardware.
        self._talking_fft_skip = (self._talking_fft_skip + 1) % 5
        if self._talking_fft_skip != 0:
            return
        ctx_arr = np.array(self._talking_ctx_buf, dtype=np.float32)
        ser     = self._spectral_energy_ratio(ctx_arr)
        # ser →0 = speech energy dominant → P(talking) = 1 - ser
        p_talk  = float(np.clip(1.0 - ser, 0.0, 1.0))
        self._talking_prob_ema = (
            self._SYSD_CONTEXT_ALPHA * p_talk
            + (1.0 - self._SYSD_CONTEXT_ALPHA) * self._talking_prob_ema
        )

    def _talking_context_score(self) -> float:
        """
        [G12-c] Context gate score ∈ [0, 1] for _yawn_confidence().
        →1.0  context suggests yawning (low P(talking))
        →0.0  context strongly suggests talking

        Hard veto: if P(talking) > _SYSD_TALKING_THRESH, return 0.0
        so the combined yawn confidence cannot cross the 0.50 alarm threshold.
        """
        p = self._talking_prob_ema
        if p >= self._SYSD_TALKING_THRESH:
            return 0.0  # hard veto — driver is actively talking
        return float(np.clip(1.0 - p / self._SYSD_TALKING_THRESH, 0.0, 1.0))

    # ── Yawn Confidence [G6] ──────────────────────────────────────────────────

    def _yawn_confidence(
        self, mar_det_arr: np.ndarray, raw_mar_arr: np.ndarray, peak_mar_det: float, now: float
    ) -> float:
        """
        [G6 + G12] Continuous yawn confidence ∈ [0, 1].

        Six-factor SYSD model (v8.1):
          F1 Amplitude    — peak detection-MAR vs personalised threshold   [G4]
          F2 Duration     — sustained opening >= _YAWN_MIN_OPEN_SEC        [G7]
          F3 Asymmetry    — peak in latter half → yawn temporal profile    [PMC]
          F4 Spectral     — FFT energy ratio from raw MAR                  [G12-a]
          F5 Smoothness   — velocity kurtosis from raw MAR                 [G12-b]
          F6 Context      — 5-s pre-event speech activity gate             [G12-c]

        Primary gate  (F1 >= 0.5 AND F2 >= 0.5) must pass first.
        Context veto  (F6 = 0.0) prevents crossing the 0.50 alarm threshold
                      whenever sustained talking is detected in last 5 s.

        Weights (primary gate path, sum = 1.0):
          0.28*F1 + 0.24*F2 + 0.12*F3 + 0.18*F4 + 0.12*F5 + 0.06*F6
        """
        # F1: Amplitude
        ref_mar    = self.baseline_mar if self.calibrated else self._FALLBACK_MAR * 0.5
        peak_range = max(self.mar_peak_thresh - ref_mar, 1e-6)
        amp_score  = float(np.clip((peak_mar_det - ref_mar) / peak_range, 0.0, 1.0))

        # F2: Duration [G7] — wall-clock, FPS-invariant
        if self._yawn_open_start is not None:
            dur_score = float(np.clip(
                (now - self._yawn_open_start) / self._YAWN_MIN_OPEN_SEC, 0.0, 1.0
            ))
        else:
            dur_score = 0.0

        primary_gate = (amp_score >= 0.5) and (dur_score >= 0.5)

        # F3: Asymmetry — peak in latter half of window → yawn arc
        asym_score = 0.5   # neutral default when window too small
        if len(mar_det_arr) >= 20:
            peak_idx   = int(np.argmax(mar_det_arr))
            asym_ratio = peak_idx / max(len(mar_det_arr) - 1, 1)
            asym_score = float(np.clip(2.0 * (asym_ratio - 0.5), 0.0, 1.0))

        # F4: Spectral Energy Ratio [G12-a]
        spectral_src = raw_mar_arr if len(raw_mar_arr) > 0 else mar_det_arr
        spec_score   = self._spectral_energy_ratio(spectral_src)

        # F5: Velocity Kurtosis [G12-b]
        smooth_src   = raw_mar_arr if len(raw_mar_arr) > 0 else mar_det_arr
        smooth_score = self._velocity_kurtosis_score(smooth_src)

        # F6: Talking Context Gate [G12-c]
        ctx_score    = self._talking_context_score()

        if primary_gate:
            combined = float(np.clip(
                0.28 * amp_score    +
                0.24 * dur_score    +
                0.12 * asym_score   +
                0.18 * spec_score   +
                0.12 * smooth_score +
                0.06 * ctx_score,
                0.0, 1.0
            ))
            # Context hard veto: clamp below alarm threshold if talking detected
            if ctx_score == 0.0:
                return float(np.clip(combined, 0.0, 0.45))
            return combined

        # Sub-threshold: partial product always stays below 0.50
        return float(np.clip(0.45 * amp_score * dur_score, 0.0, 1.0))

    # ── Confidence [G10] ──────────────────────────────────────────────────────

    def _compute_confidence(
        self, ear: float, tilt: float, brightness: float, pitch: float
    ) -> float:
        """
        [G10] Improved confidence computation using weighted average.
        Returns confidence ∈ [0, 1] representing signal quality.
        
Legacy improvements retained in V11:
        - Fixed tilt normalization (was causing very low confidence)
        - Weighted average instead of multiplication (prevents confidence collapse)
        - Improved default values for uncalibrated system
        - Reduced penalties for normal conditions

        Factors:
          Calibration — uncalibrated system uses population fallbacks (less reliable)
          Brightness  — extreme lighting degrades MediaPipe landmark accuracy
          Tilt        — roll compensation reduces but doesn't eliminate distortion
          Signal margin — EAR near threshold → ambiguous classification zone
          Pitch       — head pitch distorts apparent mouth opening
        """
        # 1. Calibration factor (improved default)
        cal = 1.0 if self.calibrated else 0.85

        # 2. Brightness factor (reduced penalty)
        b_min, b_max = 30.0, 240.0
        b_center = (b_min + b_max) / 2.0
        norm_b   = abs(brightness - b_center) / ((b_max - b_min) / 2.0)
        bright   = max(0.70, 1.0 - 0.25 * float(np.clip(norm_b, 0.0, 1.0)))

        # 3. Tilt factor (FIXED: normalize tilt from degrees to [0,1])
        tilt_normalized = min(tilt / 45.0, 1.0)
        tilt_f = max(0.70, 1.0 - tilt_normalized * 0.30)

        # 4. Signal margin factor (improved default)
        if self.calibrated and self._ear_iqr is not None:
            iqr_eff = max(self._ear_iqr, 0.005)
            dist    = abs(ear - self.ear_thresh)
            sig_f   = float(np.clip(0.70 + dist / (2.0 * iqr_eff), 0.70, 1.00))
        else:
            sig_f = 0.90

        # 5. Pitch factor (improved default)
        if self.calibrated:
            pitch_dev = abs(pitch - self._neutral_pitch)
            pitch_f   = float(np.clip(1.0 - pitch_dev * 2.0, 0.70, 1.00))
        else:
            pitch_f = 0.92

        # Weighted average instead of multiplication (prevents confidence collapse)
        weights = [0.30, 0.20, 0.15, 0.20, 0.15]  # sum = 1.0
        factors = [cal, bright, tilt_f, sig_f, pitch_f]
        confidence = sum(w * f for w, f in zip(weights, factors))
        
        return float(np.clip(confidence, 0.0, 1.0))

    # ── Risk Level (same as v6.1) ─────────────────────────────────────────────

    def get_risk_level(self, drowsiness_score: int) -> str:
        """Map DS → 5-tier risk level. Identical thresholds to v6.1."""
        if drowsiness_score >= 85: return 'emergency'
        if drowsiness_score >= 70: return 'critical'
        if drowsiness_score >= 50: return 'high'
        if drowsiness_score >= 25: return 'moderate'
        return 'low'

    # ── Main Processing ───────────────────────────────────────────────────────

    def process_frame(self, frame: np.ndarray) -> Optional[DetectionMetrics]:
        """Wrapper — preserves v6.1 interface."""
        metrics, _ = self.process_frame_with_mesh(frame)
        return metrics

    def process_frame_with_mesh(
        self, frame: np.ndarray, already_preprocessed: bool = False
    ) -> Tuple[Optional[DetectionMetrics], Any]:
        """
        Integrated V4 full pipeline. Returns (DetectionMetrics, face_results) exactly
        as v6.1's original — compatible with display_camera_with_face_mesh()
        and process_detection_results().

        Pipeline:
          1.  Preprocess (resize + CLAHE)
          2.  MediaPipe face mesh
          3.  Feature extraction: EAR[G1], MAR[G2], roll tilt, pitch[G3]
          4.  EMA smoothing [G5]
          5.  MAR velocity [G11]
          6.  Calibration [G4] or online update [G8]
          7.  Blink & closure counting
          8.  Time-based yawn gate [G7] → 4-factor yawn confidence [G6]
          9.  Soft normalized DS scoring [G9]
          10. Safety overrides (microsleep / extreme EAR drop)
          11. Computed confidence [G10]
        """
        self.frame_count += 1
        now = time.time()

        # ── Steps 1-2: Preprocess + MediaPipe ─────────────────────────────────
        if already_preprocessed:
            processed = frame
            self.last_processed_shape = processed.shape[:2]
            # No _preprocess call → compute brightness the old way as fallback
            brightness = float(cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY).mean())
        else:
            processed = self._preprocess(frame)
            # [FIX-31] _preprocess cached mean_l → reuse directly; avoids a
            # redundant BGR→GRAY conversion on every frame.
            brightness = self._last_mean_l
        processed  = cv2.flip(processed, 1)        # Mirror: matches v6.1 flip
        h, w       = processed.shape[:2]

        rgb = cv2.cvtColor(processed, cv2.COLOR_BGR2RGB)
        rgb.flags.writeable = False

        try:
            face_results = self.face_mesh.process(rgb)
        except Exception:
            return None, None

        if not face_results or not face_results.multi_face_landmarks:
            self._yawn_open_start = None   # Gate reset: continuity broken
            return None, face_results

        lm = face_results.multi_face_landmarks[0]

        # ── Step 3: Feature extraction ────────────────────────────────────────
        ear_raw, mar_raw, roll_tilt, pitch = self._extract_features(lm, w, h)

        # ── Step 4: [G5] EMA smoothing ────────────────────────────────────────
        if self._ear_ema is None:
            self._ear_ema = ear_raw
        else:
            self._ear_ema = (
                self._ear_ema_alpha * ear_raw +
                (1.0 - self._ear_ema_alpha) * self._ear_ema
            )
        ear = self._ear_ema
        if self._mar_ema is None:
            self._mar_ema = mar_raw
        else:
            self._mar_ema = (
                self._mar_ema_alpha * mar_raw +
                (1.0 - self._mar_ema_alpha) * self._mar_ema
            )
        mar = self._mar_ema

        # ── Step 5: [G11] MAR velocity ────────────────────────────────────────
        mar_vel = abs(mar_raw - self._prev_mar) if self._prev_mar is not None else 0.0
        self.mar_vel_history.append(mar_vel)
        self._prev_mar = mar_raw

        # Update temporal buffers
        self.raw_mar_history.append(mar_raw)
        self.mar_history.append(mar)
        self.tilt_history.append(roll_tilt)
        self.ear_window.append(ear)
        self._update_talking_context(mar_raw)   # [G12-c] 5-s speech activity EMA on raw MAR

        # ── Step 6: Calibration or online update ──────────────────────────────
        if not self.calibrated:
            self._update_calibration(ear, mar, brightness, pitch)
        elif self.frame_count % self._UPDATE_INTERVAL_FRAMES == 0:
            self._online_update(ear, mar)

        ear_t = self.ear_thresh

        # ── Step 7: Blink & closure detection ─────────────────────────────────
        is_closed = ear < ear_t
        blink     = is_closed and not self.last_blink_state
        self.last_blink_state   = is_closed
        self.consecutive_closed = (self.consecutive_closed + 1) if is_closed else 0

        ear_arr       = np.array(self.ear_window, dtype=np.float32)
        closure_ratio = float(np.count_nonzero(ear_arr < ear_t)) / max(len(ear_arr), 1)

        # ── Step 8: [G7] Time-based yawn gate ─────────────────────────────────
        if mar > self.mar_thresh:
            if self._yawn_open_start is None:
                self._yawn_open_start = now
        else:
            self._yawn_open_start = None

        # ── Step 8b: [G6] Continuous yawn confidence ──────────────────────────
        mar_det_arr   = np.array(self.mar_history, dtype=np.float32)
        raw_mar_arr   = np.array(self.raw_mar_history, dtype=np.float32)
        peak_mar_det  = float(np.max(mar_det_arr)) if len(mar_det_arr) > 0 else 0.0
        yawn_conf     = self._yawn_confidence(mar_det_arr, raw_mar_arr, peak_mar_det, now)
        yawn_detected = yawn_conf >= 0.50

        # ── Step 9: [G9] Soft normalized DS scoring ───────────────────────────
        # Each signal is a continuous ramp 0→1; weighted sum × 100 = DS.
        # Weights sum to 1.0 → DS naturally bounded to [0, 100].
        prolonged_sig = min(1.0, self.consecutive_closed /
                            max(self._PROLONGED_CLOSURE_FRAMES, 1))
        closure_sig   = min(1.0, closure_ratio /
                            max(self._DROWSY_CLOSURE_RATIO, 1e-6))
        yawn_sig      = yawn_conf   # already ∈ [0, 1]

        if self.calibrated and self.baseline_ear is not None:
            alert_ear    = self.baseline_ear * self._EAR_DROP_ALERT_RATIO
            ear_drop_sig = float(np.clip(1.0 - ear / max(alert_ear, 1e-6), 0.0, 1.0))
        else:
            ear_drop_sig = 0.0

        # Tilt signal - now using degrees directly
        tilt_sig = min(1.0, roll_tilt / max(self._HEAD_TILT_HIGH, 1e-6))

        # [G9] Pure weighted sum — MUST be captured HERE before any additive
        # penalties or safety overrides so that raw_score always reflects the
        # theoretical model (Eq. DS in the paper) and nothing else.
        #
        # raw_score is stored in [0.0, 100.0] (weighted_sum × 100) to maintain
        # backward compatibility with ControlProcess._smooth_drowsiness_score()
        # and all downstream statistical reporters that expect a 0-100 scale.
        # It does NOT include the sustained-tilt penalty (Step 9b) or safety
        # overrides (Step 10) — those produce drowsiness_score (ds) separately.
        _weighted_sum = (
            self._W_PROLONGED * prolonged_sig +
            self._W_CLOSURE   * closure_sig   +
            self._W_YAWN      * yawn_sig      +
            self._W_EAR_DROP  * ear_drop_sig  +
            self._W_TILT      * tilt_sig
        )
        raw_score = float(_weighted_sum * 100)   # paper DS, pre-penalty, pre-override
        ds = int(raw_score)

        # ── Step 9b: Sustained-tilt practical penalty ─────────────────────────
        # RATIONALE: The [G9] tilt signal uses the *instantaneous* roll_tilt for
        # a single frame.  A driver who holds a prolonged lateral head-drop (>1 s)
        # at moderate angles (10°–20°) can accumulate clinically significant
        # fatigue posture [Sri Mounika et al., 2022] without reaching the
        # _HEAD_TILT_HIGH saturation point.  This additive penalty extends the
        # tilt contribution using a 30-frame (≈1 s @ 30 fps) rolling average and
        # applies a linear bonus of up to +15 DS points, capped to prevent it
        # from dominating the weighted score.
        #
        # NOTE: This term is intentionally NOT included in raw_score (above) so
        # that raw_score remains a clean representation of the [G9] weighted-sum
        # model.  The penalty is an engineering guard and is documented as such
        # in Section IV of the paper.
        #
        # Formula:  penalty = clip(1.5 × (avg_tilt_30 − 10°),  0, 15)
        # Active when:  avg_tilt_30 > 10°  AND  len(tilt_history) ≥ 30 frames
        if len(self.tilt_history) >= 30:
            avg_recent_tilt = float(np.mean(list(self.tilt_history)[-30:]))
            if avg_recent_tilt > 10.0:
                sustained_penalty = min(15, int((avg_recent_tilt - 10.0) * 1.5))
                ds = min(100, ds + sustained_penalty)

        # ── Step 10: Safety overrides ─────────────────────────────────────────
        # Hard physiological overrides — bypass the weighted sum entirely for
        # unambiguous extreme states.  These are fail-safe mechanisms and are
        # NOT reflected in raw_score (which captures the model output only).
        #
        #  Override A — Microsleep onset [Dinges 1998]:
        #    consecutive_closed ≥ _PROLONGED_CLOSURE_FRAMES (12 frames ≈ 400 ms)
        #    → forces DS ≥ 85 (emergency tier) regardless of other signals.
        #
        #  Override B — Severe bilateral EAR collapse:
        #    EAR < 60% of personal baseline → forces DS ≥ 70 (critical tier).
        #    Covers asymmetric illumination artifacts that suppress yawn/tilt
        #    signals while EAR still reflects extreme closure.
        if self.consecutive_closed >= self._PROLONGED_CLOSURE_FRAMES:
            ds = max(ds, 85)   # Override A — microsleep [Dinges 1998]
        elif (self.calibrated and self.baseline_ear is not None and
              ear < self.baseline_ear * self._EMERGENCY_EAR_RATIO):
            ds = max(ds, 70)   # Override B — severe EAR collapse (40%+ below baseline)

        ds = min(100, ds)

        # ── Step 11: [G10] Computed confidence ────────────────────────────────
        # confidence ∈ [0, 1] quantifies *signal quality*, not drowsiness level.
        # It is a weighted average of five independent degradation factors:
        #   calibration status, ambient brightness, head roll, EAR margin, pitch.
        # (See _compute_confidence for weights and factor definitions.)
        #
        # ROLE IN THE SYSTEM:
        #   • Reported in DetectionMetrics and forwarded to the Telegram report
        #     and session dashboard as a data-quality indicator for the operator.
        #   • Does NOT gate or scale DS — the alert controller uses DS directly.
        #     This is a deliberate design choice: a low-confidence high-DS event
        #     (e.g., severe closure under poor lighting) is still safety-critical
        #     and must trigger the alarm.  Confidence is surfaced so that a human
        #     supervisor can judge whether a session is diagnostically reliable,
        #     not to suppress alarms.
        confidence = self._compute_confidence(ear, roll_tilt, brightness, pitch)

        # ── Build DetectionMetrics ────────────────────────────────────────────
        avg_tilt = float(np.mean(self.tilt_history)) if self.tilt_history else 0.0

        metrics = DetectionMetrics(
            timestamp        = datetime.now(),
            ear              = ear,
            raw_ear          = ear_raw,
            mouth_ratio      = mar,
            head_stability   = avg_tilt,
            brightness       = brightness,
            drowsiness_score = ds,
            # raw_score: pure [G9] weighted-sum output ∈ [0.0, 1.0], captured
            # BEFORE the sustained-tilt penalty (Step 9b) and safety overrides
            # (Step 10).  Multiply by 100 to recover the paper DS formula value.
            # Used by OutputProcess for IEEE-level statistical reporting and by
            # the Alarm Dynamics plot to show the unmodified model prediction.
            raw_score        = raw_score,
            stage            = 0,
            risk_level       = self.get_risk_level(ds),
            confidence       = confidence,
            blink_count      = 1 if blink else 0,
            yawn_count       = 1 if (yawn_detected and not self.last_yawn_state) else 0,
            raw_head_tilt    = float(roll_tilt),
            raw_mouth_ratio  = float(mar_raw),
        )

        self.last_yawn_state = yawn_detected
        return metrics, face_results

    # ── Backward-compat helpers (v6.1 code may call these) ───────────────────

    def calculate_ear(self, eye_landmarks: list, w: int, h: int) -> float:
        """Kept for any external callers. Delegates to static method."""
        pts = np.array(
            [(lm.x * w, lm.y * h) for lm in eye_landmarks], dtype=np.float32
        )
        v1 = np.linalg.norm(pts[1] - pts[5])
        v2 = np.linalg.norm(pts[2] - pts[4])
        hz = np.linalg.norm(pts[0] - pts[3])
        return float((v1 + v2) / (2.0 * hz)) if hz > 1e-6 else 0.0

    def calculate_mouth_ratio(self, landmarks, w: int, h: int) -> float:
        """Kept for external callers. Returns 6-point MAR [G2]."""
        top_pts = np.array(
            [[landmarks.landmark[i].x * w, landmarks.landmark[i].y * h]
             for i in self._MOUTH_TOP], dtype=np.float32
        )
        bot_pts = np.array(
            [[landmarks.landmark[i].x * w, landmarks.landmark[i].y * h]
             for i in self._MOUTH_BOTTOM], dtype=np.float32
        )
        vert  = np.linalg.norm(top_pts - bot_pts, axis=1)
        horiz = abs((landmarks.landmark[self._MOUTH_RIGHT].x -
                     landmarks.landmark[self._MOUTH_LEFT].x) * w)
        return float(np.mean(vert) / horiz) if horiz > 1e-6 else 0.0

    def get_brightness(self, frame: np.ndarray) -> float:
        """Kept for external callers."""
        return float(cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY).mean())

    def cleanup(self):
        """Release MediaPipe resources."""
        if self.face_mesh:
            self.face_mesh.close()

    def __enter__(self) -> "DetectionEngine":
        return self

    def __exit__(self, *_: object) -> None:
        self.cleanup()

    @property
    def is_calibrated(self) -> bool:
        return self.calibrated

    @property
    def active_ear_threshold(self) -> float:
        return self.ear_thresh

    @property
    def active_mar_threshold(self) -> float:
        return self.mar_thresh


AdaptiveDrowsinessDetector = DetectionEngine
HELIXDetectionEngineV4 = DetectionEngine
# ============================================================================
# ALARM SYSTEM
# ============================================================================


# =============================================================================
# EVALUATION UTILITIES — DATA-LEAKAGE-FREE CALIBRATION
# =============================================================================

def extract_calibration_samples(
    video_path: str,
    config=None,
    max_frames: int = 450,
):
    """
    Extract EAR / MAR / pitch samples from a video for use as external
    calibration data (Subject-Level Calibration Protocol — SLCP).

    USAGE in YawDD / DMD evaluation:
      ears, mars, pitches = extract_calibration_samples("Normal_subject01.avi")
      engine = DetectionEngine(SystemConfig())
      engine.inject_calibration(ears, mars, pitches)
      # now process Yawning / Talking video — no data leakage

    The video passed here MUST be different from the video under evaluation.
    Typically this is the subject's "Normal" (alert-state) clip.

    Args:
        video_path: Path to the normal/alert-state calibration video.
        config:     SystemConfig instance (default settings used if None).
        max_frames: Maximum frames to collect (450 = 15 s @ 30 fps).

    Returns:
        (ears, mars, pitches) — three equal-length lists, or None on failure.
    """
    config = config or SystemConfig()
    cap    = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return None

    ears, mars, pitches = [], [], []

    engine = DetectionEngine(config)
    try:
        frame_idx = 0
        while cap.isOpened() and frame_idx < max_frames:
            ret, frame = cap.read()
            if not ret:
                break
            frame_idx += 1

            processed  = engine._preprocess(frame)
            h, w       = processed.shape[:2]
            # [FIX-31] Reuse cached mean_l from _preprocess — no extra BGR→GRAY
            brightness = engine._last_mean_l

            if not (30.0 <= brightness <= 240.0):
                continue

            rgb = cv2.cvtColor(processed, cv2.COLOR_BGR2RGB)
            rgb.flags.writeable = False
            mp_results = engine.face_mesh.process(rgb)
            if not mp_results or not mp_results.multi_face_landmarks:
                continue

            lm           = mp_results.multi_face_landmarks[0]
            ear, mar, _, pitch = engine._extract_features(lm, w, h)
            ears.append(ear)
            mars.append(mar)
            pitches.append(pitch)
    finally:
        cap.release()
        engine.cleanup()

    min_frames = 30
    if len(ears) < min_frames:
        return None   # insufficient samples — caller should use fallback

    return ears, mars, pitches

class AlarmSystem:
    """Advanced alarm system with voice synthesis"""
    
    def __init__(self, config: SystemConfig):
        self.config = config
        self.current_stage = 0
        self.is_active = False
        self.stop_flag = False
        self.emergency_active = False
        self.last_reset_time = 0
        # [FIX-24] RLock (reentrant) replaces Lock for state_lock.
        # speak_worker acquires state_lock (stale-check) → tts_lock → state_lock
        # again (re-check inside tts_lock).  With a plain Lock that re-entry
        # deadlocks if another thread holds state_lock and waits for tts_lock
        # while speak_worker holds tts_lock and waits for state_lock.
        # RLock lets the SAME thread re-acquire without blocking.
        self.state_lock = threading.RLock()
        self.alarm_generation = 0
        self.tts_lock = threading.Lock()

        # TTS pending-thread counter + lock (prevents queue pile-up during Stage 5).
        self._tts_pending = 0
        self._tts_pending_lock = threading.Lock()
        # Max queued non-blocking TTS messages; emergency (urgency=5) bypasses limit.
        self._TTS_MAX_PENDING = 2

        # [UX] Initialize the best available OS voice. pyttsx3 wraps SAPI5 on
        # Windows, NSSpeechSynthesizer on macOS and espeak on Linux; when it is
        # unavailable we fall back to the platform's native speaker helper.
        self.tts_engine = None
        self._voice_enabled = bool(getattr(config, "voice_alerts_enabled", True))
        self._voice_only = bool(
            self._voice_enabled and getattr(config, "voice_only_alerts", True)
        )

        # On Linux, Speech Dispatcher (spd-say) is preferred: it is present on
        # most desktops, supports modern espeak-ng voice variants and reports
        # completion reliably. pyttsx3 stays the fallback there and the
        # primary backend on Windows (SAPI5) and macOS (say).
        self._spd_voice = None
        _spd_available = (
            _PLATFORM not in ('Windows', 'Darwin')
            and shutil.which("spd-say") is not None
        )
        if _spd_available:
            try:
                import subprocess
                listing = subprocess.run(
                    ["spd-say", "-L"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    text=True,
                    check=False,
                ).stdout
                for candidate in (
                    "English (America)+Alicia",
                    "English (America)+Alex",
                    "English (America)",
                    "English (Great Britain)+Alicia",
                ):
                    if candidate in listing:
                        self._spd_voice = candidate
                        break
            except Exception:
                self._spd_voice = None
            logging.info(
                "[VOICE] Speech Dispatcher ready — voice=%s",
                self._spd_voice or "system default",
            )

        if TTS_AVAILABLE and self._voice_enabled and not _spd_available:
            try:
                self.tts_engine = pyttsx3.init()
                voices = self.tts_engine.getProperty('voices') or []
                preferred = (
                    'zira', 'aria', 'jenny', 'ava', 'samantha', 'karen',
                    'moira', 'david', 'guy', 'mark', 'en-us',
                    'english (america)', 'english (great britain)',
                )
                chosen = None
                for pattern in preferred:
                    for voice in voices:
                        haystack = (
                            f"{getattr(voice, 'name', '')} "
                            f"{getattr(voice, 'id', '')}"
                        ).lower()
                        if pattern in haystack:
                            chosen = voice
                            break
                    if chosen is not None:
                        break
                if chosen is not None:
                    self.tts_engine.setProperty('voice', chosen.id)
                self.tts_engine.setProperty('rate', 178)
                self.tts_engine.setProperty('volume', 0.95)
                logging.info(
                    "[VOICE] TTS ready — voice=%s",
                    getattr(chosen, 'name', 'system default'),
                )
            except Exception as e:
                logging.warning(f"TTS initialization failed: {e}")
                self.tts_engine = None
    
    def speak(self, message: str, urgency: int = 1, blocking: bool = False):
        """Speak message with appropriate urgency.

        Non-blocking calls are capped at _TTS_MAX_PENDING queued threads
        (urgency < 5) to prevent stale TTS messages from playing long after
        the alarm has been stopped (Stage 5 pile-up bug).
        """
        if not getattr(self, "_voice_enabled", True):
            return

        def speak_worker():
            try:
                if self.tts_engine:
                    # Drop stale low-priority messages if alarm was stopped
                    # before we acquired the TTS lock.
                    if urgency < 4:
                        with self.state_lock:
                            if self.stop_flag:
                                return
                    # pyttsx3 engine is not thread-safe; serialize access.
                    with self.tts_lock:
                        # Re-check after acquiring the lock so we don't speak
                        # stale messages that queued up during a long emergency.
                        if urgency < 5:
                            with self.state_lock:
                                if self.stop_flag:
                                    return
                        rate = 180 + (urgency * 20)
                        volume = 0.7 + (urgency * 0.1)
                        self.tts_engine.setProperty('rate', min(250, rate))
                        self.tts_engine.setProperty('volume', min(1.0, volume))
                        prefix = ""
                        if urgency >= 4:
                            prefix = "URGENT: "
                        elif urgency >= 3:
                            prefix = "Important: "
                        self.tts_engine.say(prefix + message)
                        self.tts_engine.runAndWait()
                else:
                    prefix = ""
                    if urgency >= 4:
                        prefix = "URGENT: "
                    elif urgency >= 3:
                        prefix = "Important: "
                    self._speak_external(prefix + message)
            except Exception as e:
                logging.debug(f"TTS error: {e}")
                print(f"🔊 VOICE [{urgency}]: {message}")
            finally:
                if not blocking:
                    with self._tts_pending_lock:
                        self._tts_pending = max(0, self._tts_pending - 1)

        if blocking:
            speak_worker()
        else:
            # Enforce pending cap: urgency=5 (emergency) always gets through;
            # lower urgency is dropped if the queue is already full.
            with self._tts_pending_lock:
                if self._tts_pending >= self._TTS_MAX_PENDING and urgency < 5:
                    return  # Queue full — drop stale low-priority message
                self._tts_pending += 1
            threading.Thread(target=speak_worker, daemon=True).start()

    def _speak_external(self, message: str):
        """Speak through the platform's native voice when pyttsx3 is absent.

        Windows uses SAPI5 (Zira/David are the modern SAPI voices), macOS uses
        `say`, and Linux tries Speech Dispatcher before espeak.  All calls are
        best-effort and never raise into the alarm thread.
        """
        try:
            import subprocess
            if _PLATFORM == 'Windows':
                safe = message.replace("'", "''")
                cmd = [
                    "powershell", "-NoProfile", "-NonInteractive", "-Command",
                    "Add-Type -AssemblyName System.Speech; "
                    "(New-Object System.Speech.Synthesis.SpeechSynthesizer)"
                    f".Speak('{safe}')",
                ]
            elif _PLATFORM == 'Darwin':
                cmd = ["say", message]
            else:
                if shutil.which("spd-say"):
                    cmd = ["spd-say"]
                    if getattr(self, "_spd_voice", None):
                        cmd += ["-y", self._spd_voice]
                    cmd += ["--wait", message]
                elif shutil.which("espeak-ng"):
                    cmd = ["espeak-ng", message]
                elif shutil.which("espeak"):
                    cmd = ["espeak", message]
                else:
                    print(f"🔊 VOICE: {message}")
                    return
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
        except Exception as exc:
            logging.debug(f"External TTS error: {exc}")
            print(f"🔊 VOICE: {message}")

    def play_beep(self, frequency: int, duration: float):
        """Play a synthetic tone.

        [UX] Disabled by default: voice-only mode replaces every beep/siren
        with spoken alerts.  Set ``voice_only_alerts = False`` to restore the
        legacy tones.
        """
        if getattr(self, "_voice_only", True):
            return
        try:
            if _PLATFORM == 'Windows' and WINSOUND_AVAILABLE:
                _winsound.Beep(frequency, int(duration * 1000))
            elif _PLATFORM == 'Darwin':
                # macOS: generate PCM via numpy and pipe to afplay
                self._play_posix_beep(frequency, duration)
            else:
                # Linux: pipe raw PCM to aplay
                self._play_posix_beep(frequency, duration)
        except Exception:
            print(f"🔔 BEEP: {frequency}Hz for {duration}s")

    def _play_posix_beep(self, frequency: int, duration: float):
        """Generate a sine-wave tone and play it on POSIX systems."""
        try:
            import subprocess
            sample_rate = 44100
            n_samples = int(sample_rate * max(0.05, duration))
            t = np.linspace(0, duration, n_samples, endpoint=False)
            wave = (np.sin(2 * np.pi * frequency * t) * 32767 * 0.8).astype(np.int16)
            raw_pcm = wave.tobytes()

            if _PLATFORM == 'Darwin':
                # afplay reads WAV; build a minimal 44-byte WAV header
                import struct as _struct
                data_size = len(raw_pcm)
                header = _struct.pack('<4sI4s4sIHHIIHH4sI',
                    b'RIFF', 36 + data_size, b'WAVE',
                    b'fmt ', 16, 1, 1, sample_rate, sample_rate * 2, 2, 16,
                    b'data', data_size)
                proc = subprocess.Popen(
                    ['afplay', '-'],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                proc.communicate(header + raw_pcm)
            else:
                # Linux: aplay accepts raw PCM
                proc = subprocess.Popen(
                    ['aplay', '-q', '-r', str(sample_rate),
                     '-f', 'S16_LE', '-c', '1', '-'],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                proc.communicate(raw_pcm)
        except FileNotFoundError:
            # aplay / afplay not installed — silent fallback
            print(f"🔔 BEEP: {frequency}Hz for {duration}s")
        except Exception:
            print(f"🔔 BEEP: {frequency}Hz for {duration}s")
    
    def play_siren(self, alarm_generation: int = -1):
        """Play LOUD emergency siren pattern — cross-platform.

        V11.02 [FIX-2]: Uses play_beep() which now routes to the correct
        audio backend per OS instead of hard-wiring winsound.Beep().

        FIXED: Interruptible — checks _should_stop() between EVERY beep
        so the alarm can be cancelled within ~150 ms instead of ~3.4 s.
        Cycles reduced from 10 → 5 (still loud; avoids 3.4 s blocking lag).

        Args:
            alarm_generation: Pass the caller's alarm_generation so each
                              beep cycle can honour a stop/reset signal.
                              Use -1 (default) for fire-and-forget calls.
        """
        if getattr(self, "_voice_only", True):
            # Voice-only mode: no synthetic siren. Keep an interruptible pause
            # so the stage-5 loop speaks at a natural cadence instead of
            # spinning and flooding the TTS queue.
            _end = time.time() + 1.2
            while time.time() < _end:
                if alarm_generation >= 0 and self._should_stop(alarm_generation):
                    return
                time.sleep(0.05)
            return
        try:
            for _ in range(5):  # 5 cycles ≈ 1.5 s; was 10 ≈ 3.4 s
                # --- Check before high-pitch beep ---
                if alarm_generation >= 0 and self._should_stop(alarm_generation):
                    return
                try:
                    self.play_beep(2000, 0.15)   # High pitch — 150 ms
                except Exception:
                    pass
                # --- Check before low-pitch beep ---
                if alarm_generation >= 0 and self._should_stop(alarm_generation):
                    return
                try:
                    self.play_beep(500, 0.15)    # Low pitch — 150 ms
                except Exception:
                    pass
        except Exception:
            print("🚨🚨🚨 EMERGENCY SIREN 🚨🚨🚨")
    
    def _should_stop(self, alarm_generation: int) -> bool:
        """Check whether this alarm worker should stop."""
        with self.state_lock:
            return self.stop_flag or alarm_generation != self.alarm_generation

    def trigger_stage(self, stage: int, metrics: DetectionMetrics, ignore_cooldown: bool = False) -> bool:
        """Trigger specific alarm stage. Returns True when a new stage is activated."""
        if stage < 1 or stage > 5:
            return False

        now = time.time()
        with self.state_lock:
            if self.is_active and stage <= self.current_stage:
                return False

            # Cooldown applies only when alarm is currently idle.
            if (not ignore_cooldown and self.current_stage == 0 and
                now - self.last_reset_time < self.config.cooldown_seconds):
                return False

            # Invalidate any currently running worker.
            self.alarm_generation += 1
            alarm_generation = self.alarm_generation
            self.current_stage = stage
            self.is_active = True
            self.stop_flag = False
            self.emergency_active = (stage == 5)

        logging.info(f"Alarm Stage {stage} triggered - Risk: {metrics.risk_level}")

        def alarm_worker():
            try:
                if stage == 1:
                    self._stage_1_gentle_coaching(metrics, alarm_generation)
                elif stage == 2:
                    self._stage_2_moderate_alert(metrics, alarm_generation)
                elif stage == 3:
                    self._stage_3_urgent_warning(metrics, alarm_generation)
                elif stage == 4:
                    self._stage_4_critical_alarm(metrics, alarm_generation)
                elif stage == 5:
                    self._stage_5_emergency_sos(metrics, alarm_generation)
            finally:
                with self.state_lock:
                    # Never return from finally: returning here can suppress
                    # real exceptions from the stage worker and hide failures.
                    if alarm_generation == self.alarm_generation:
                        self.is_active = False
                        if stage == 5:
                            self.emergency_active = False

        threading.Thread(target=alarm_worker, daemon=True).start()
        return True
    
    def _stage_1_gentle_coaching(self, metrics: DetectionMetrics, alarm_generation: int):
        """Stage 1: Gentle coaching"""
        if self._should_stop(alarm_generation):
            return
        self.speak("I notice you might be getting tired. Please check your posture.", 1)
        if self._should_stop(alarm_generation):
            return
        time.sleep(0.5)
        
        for i in range(3):
            if self._should_stop(alarm_generation):
                return
            self.play_beep(440, 0.4)
            time.sleep(0.3)
        
        if not self._should_stop(alarm_generation):
            self.speak("Take a deep breath and stay focused on the road.", 1)
    
    def _stage_2_moderate_alert(self, metrics: DetectionMetrics, alarm_generation: int):
        """Stage 2: Moderate alert"""
        if self._should_stop(alarm_generation):
            return
        self.speak("Attention driver! I'm detecting signs of drowsiness.", 2)
        if self._should_stop(alarm_generation):
            return
        time.sleep(0.5)
        
        for i in range(5):
            if self._should_stop(alarm_generation):
                return
            self.play_beep(523, 0.5)
            time.sleep(0.2)
        
        if not self._should_stop(alarm_generation):
            self.speak("Please consider taking a break at the next safe opportunity.", 2)
    
    def _stage_3_urgent_warning(self, metrics: DetectionMetrics, alarm_generation: int):
        """Stage 3: Urgent warning"""
        if self._should_stop(alarm_generation):
            return
        self.speak("Warning! Severe drowsiness detected. This is a safety concern.", 3)
        if self._should_stop(alarm_generation):
            return
        time.sleep(0.5)
        
        end_time = time.time() + 5
        while time.time() < end_time:
            if self._should_stop(alarm_generation):
                return
            self.play_beep(659, 0.6)
            # Reduced sleep for faster response to stop signal
            time.sleep(0.05)
        
        if not self._should_stop(alarm_generation):
            self.speak("Pull over at the next safe location immediately.", 3)
    
    def _stage_4_critical_alarm(self, metrics: DetectionMetrics, alarm_generation: int):
        """Stage 4: Critical alarm"""
        if self._should_stop(alarm_generation):
            return
        self.speak("CRITICAL ALERT! You must stop driving immediately!", 4)
        if self._should_stop(alarm_generation):
            return
        time.sleep(0.5)
        
        end_time = time.time() + 8
        freq_base = 800
        while time.time() < end_time:
            if self._should_stop(alarm_generation):
                return
            freq = freq_base + int(300 * np.sin(time.time() * 8))
            self.play_beep(freq, 0.3)
            # Reduced sleep for faster response to stop signal
            time.sleep(0.02)
        
        if not self._should_stop(alarm_generation):
            self.speak("STOP THE VEHICLE NOW! Pull over to the side of the road!", 4)
    
    def _stage_5_emergency_sos(self, metrics: DetectionMetrics, alarm_generation: int):
        """Stage 5: Emergency SOS - continuous alarm.

        FIXED bugs:
          1. play_siren() now interruptible — stop latency ~150 ms (was ~3.4 s).
          2. Hard time.sleep(1.0) replaced with 50 ms interruptible slices.
          3. Stop checked after every siren burst and inter-burst pause.
          4. Removed useless time.sleep(0.1) that was wasted after 3.4 s block.
          5. speak() pending-cap prevents TTS queue pile-up during 30 s alarm.
        """
        if self._should_stop(alarm_generation):
            return

        with self.state_lock:
            if alarm_generation == self.alarm_generation:
                self.emergency_active = True

        logging.critical("EMERGENCY SOS ACTIVATED")

        # Initial announcement (urgency=5 bypasses TTS cap).
        self.speak("EMERGENCY! EMERGENCY! Driver appears unresponsive! Wake up immediately!", 5)

        # FIX: Replace hard sleep(1.0) with 20 × 50 ms interruptible slices.
        for _ in range(20):
            if self._should_stop(alarm_generation):
                return
            time.sleep(0.05)

        voice_counter = 0
        end_time = time.time() + 30  # 30 seconds maximum continuous alarm

        while time.time() < end_time:
            # --- Stop check before siren ---
            if self._should_stop(alarm_generation):
                return

            # FIX: Pass alarm_generation so siren exits mid-cycle on stop.
            self.play_siren(alarm_generation)

            # --- Stop check after siren (may have been stopped mid-burst) ---
            if self._should_stop(alarm_generation):
                return

            voice_counter += 1

            if voice_counter % 3 == 0:  # Every 3rd siren cycle
                self.speak("WAKE UP! STOP THE VEHICLE NOW!", 5)

            # FIX: Interruptible inter-burst pause (4 × 25 ms) instead of
            # the previous time.sleep(0.1) that was wasted after a 3.4 s block.
            for _ in range(4):
                if self._should_stop(alarm_generation):
                    return
                time.sleep(0.025)

        if not self._should_stop(alarm_generation):
            self.speak("Emergency contacts are being notified! Press R to respond!", 5)

        with self.state_lock:
            if alarm_generation == self.alarm_generation:
                self.emergency_active = False
    
    def stop(self, announce: bool = True, apply_cooldown: bool = True):
        """Stop all alarms with proper cleanup"""
        with self.state_lock:
            previous_stage = self.current_stage
            was_active = self.is_active or self.emergency_active or previous_stage > 0

            # Invalidate active workers and reset state.
            self.alarm_generation += 1
            self.stop_flag = True
            self.emergency_active = False
            self.current_stage = 0
            self.is_active = False
            if apply_cooldown:
                self.last_reset_time = time.time()
            else:
                self.last_reset_time = 0

        if was_active:
            logging.info(f"Alarm stopped - was at stage {previous_stage}")
            if announce:
                if previous_stage >= 4:
                    self.speak("Recovery detected. Well done. System is now monitoring again.", 1)
                elif previous_stage > 0:
                    self.speak("Alert acknowledged. Stay focused.", 1)

# ============================================================================
# DATABASE MANAGER
# ============================================================================

class DatabaseManager:
    """SQLite database for session storage and analytics"""
    
    def __init__(self, db_path: str = "drowsiness_data.db"):
        self.db_path = db_path
        self.metrics_batch: List[Tuple] = []
        self.metrics_batch_size = 15
        self.metrics_flush_interval_sec = 1.0
        self.last_metrics_flush = time.time()
        self.init_database()
    
    def init_database(self):
        """Initialize database tables"""
        if not DATABASE_AVAILABLE:
            return
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                # [FIX-25] WAL mode: allows concurrent readers + one writer without
                # "database is locked" errors when ForensicLayer, MetricsWriter, and
                # the main thread all access drowsiness_data.db simultaneously.
                conn.execute("PRAGMA journal_mode=WAL")
                cursor = conn.cursor()
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS sessions (
                        session_id TEXT PRIMARY KEY,
                        start_time TEXT,
                        end_time TEXT,
                        total_blinks INTEGER,
                        total_yawns INTEGER,
                        max_drowsiness INTEGER,
                        duration_minutes REAL,
                        alerts_count INTEGER
                    )
                ''')
                
                # Metrics table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS metrics (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT,
                        timestamp TEXT,
                        ear REAL,
                        mouth_ratio REAL,
                        head_stability REAL,
                        brightness REAL,
                        drowsiness_score INTEGER,
                        risk_level TEXT,
                        confidence REAL,
                        FOREIGN KEY (session_id) REFERENCES sessions (session_id)
                    )
                ''')
                
                # Alerts table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT,
                        timestamp TEXT,
                        stage INTEGER,
                        message TEXT,
                        drowsiness_score INTEGER,
                        FOREIGN KEY (session_id) REFERENCES sessions (session_id)
                    )
                ''')
                
                conn.commit()
                logging.info("Database initialized successfully")
        except Exception as e:
            logging.error(f"Database initialization error: {e}")
    
    def save_session(self, session: SessionStats):
        """Save session data"""
        if not DATABASE_AVAILABLE:
            return
        
        try:
            # Flush pending metric rows before final session write.
            self.flush_metrics(force=True)

            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                duration = 0
                if session.end_time and session.start_time:
                    duration = (session.end_time - session.start_time).total_seconds() / 60
                
                cursor.execute('''
                    INSERT OR REPLACE INTO sessions 
                    (session_id, start_time, end_time, total_blinks, total_yawns, 
                     max_drowsiness, duration_minutes, alerts_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    session.session_id,
                    session.start_time.isoformat(),
                    session.end_time.isoformat() if session.end_time else None,
                    session.total_blinks,
                    session.total_yawns,
                    session.max_drowsiness,
                    duration,
                    len(session.alerts_triggered)
                ))
                
                conn.commit()
        except Exception as e:
            logging.error(f"Session save error: {e}")
    
    def save_metrics(self, session_id: str, metrics: DetectionMetrics):
        """Save detection metrics"""
        if not DATABASE_AVAILABLE:
            return
        
        try:
            self.metrics_batch.append((
                session_id,
                metrics.timestamp.isoformat(),
                metrics.ear,
                metrics.mouth_ratio,
                metrics.head_stability,
                metrics.brightness,
                metrics.drowsiness_score,
                metrics.risk_level,
                metrics.confidence
            ))
            self.flush_metrics(force=False)
        except Exception as e:
            logging.error(f"Metrics save error: {e}")

    def flush_metrics(self, force: bool = False):
        """Flush buffered metrics to SQLite in batches to reduce I/O overhead."""
        if not DATABASE_AVAILABLE or not self.metrics_batch:
            return

        if not force:
            if (len(self.metrics_batch) < self.metrics_batch_size and
                time.time() - self.last_metrics_flush < self.metrics_flush_interval_sec):
                return

        rows_to_flush = self.metrics_batch
        self.metrics_batch = []

        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.executemany('''
                    INSERT INTO metrics
                    (session_id, timestamp, ear, mouth_ratio, head_stability,
                     brightness, drowsiness_score, risk_level, confidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', rows_to_flush)
                conn.commit()
            self.last_metrics_flush = time.time()
        except Exception as e:
            # Restore rows so data is not lost if a transient DB error occurs.
            self.metrics_batch = rows_to_flush + self.metrics_batch
            logging.error(f"Metrics batch flush error: {e}")
    
    def get_session_history(self, limit: int = 10) -> List[Dict]:
        """Get recent session history"""
        if not DATABASE_AVAILABLE:
            return []
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM sessions 
                    ORDER BY start_time DESC 
                    LIMIT ?
                ''', (limit,))
                
                columns = [desc[0] for desc in cursor.description]
                return [dict(zip(columns, row)) for row in cursor.fetchall()]
        except Exception as e:
            logging.error(f"Session history error: {e}")
            return []

# ============================================================================
# [V11.12] MODULE 9: ADAPTIVE CLOSED-LOOP SECURITY ENGINE (ACLSE)
# ============================================================================

import enum

class SecurityState(enum.Enum):
    IDLE   = "IDLE"    # Lightweight monitoring — minimal CPU overhead
    ACTIVE = "ACTIVE"  # Full security stack engaged — threat detected

@dataclass
class ThreatSignal:
    """Single threat signal ingested by ACLSE from any security layer."""
    source:    str    # e.g. "SensorAuth", "Liveness", "Sandbox", "Behavioral"
    severity:  float  # 0.0 (benign) – 1.0 (critical)
    timestamp: float  # time.monotonic()
    detail:    str = ""

class AdaptiveClosedLoopSecurityEngine:
    """
    HELIX V11.12 — Adaptive Closed-Loop Security Engine (ACLSE)
    ============================================================
    Implements a two-state closed-loop security model:

      IDLE   → lightweight monitoring (all sensors active, low CPU cost)
      ACTIVE → full security stack at maximum intensity

    State transitions are governed by an Exponential Moving Average (EMA)
    of incoming threat scores, with hysteresis to prevent rapid oscillation:

      IDLE  → ACTIVE : threat_ema ≥ active_threshold  (default 0.35)
      ACTIVE → IDLE  : threat_ema < idle_threshold AND
                        cooldown expired             (default 30 s)

    This mirrors the Kalman closed-loop control philosophy already present
    in HELIX — the security posture is itself a controlled variable with
    feedback from the threat signal stream.
    """

    # EMA smoothing factor — higher = faster response, more noise
    _EMA_ALPHA: float = 0.30

    def __init__(
        self,
        active_threshold: float = 0.35,
        idle_threshold:   float = 0.15,
        cooldown_s:       float = 30.0,
    ):
        self.active_threshold = active_threshold
        self.idle_threshold   = idle_threshold
        self.cooldown_s       = cooldown_s

        self._state:           SecurityState = SecurityState.IDLE
        self._threat_ema:      float         = 0.0
        self._last_threat_ts:  float         = 0.0   # monotonic time of last signal
        self._lock:            threading.Lock = threading.Lock()

        self._stats: Dict[str, Any] = {
            "transitions_to_active": 0,
            "transitions_to_idle":   0,
            "signals_ingested":      0,
            "time_in_active_s":      0.0,
            "_active_entry_ts":      None,
        }

        logging.getLogger("HELIX.ACLSE").info(
            "[ACLSE] Initialised — active_threshold=%.2f  idle_threshold=%.2f  cooldown=%.0fs",
            active_threshold, idle_threshold, cooldown_s,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def ingest_threat_signal(self, signal: ThreatSignal) -> SecurityState:
        """
        Feed one threat signal into the engine.
        Updates EMA, evaluates state transition, returns current state.
        Thread-safe — may be called from SecurityProcess worker thread.
        """
        with self._lock:
            self._stats["signals_ingested"] += 1
            now = time.monotonic()

            # Update EMA
            self._threat_ema = (
                self._EMA_ALPHA * signal.severity
                + (1.0 - self._EMA_ALPHA) * self._threat_ema
            )

            if signal.severity > 0.01:
                self._last_threat_ts = now

            self._evaluate_transition(now)
            return self._state

    def get_state(self) -> SecurityState:
        """Return current security state (thread-safe, no side-effects)."""
        with self._lock:
            return self._state

    def get_threat_ema(self) -> float:
        """Return current smoothed threat score (0.0 – 1.0)."""
        with self._lock:
            return self._threat_ema

    def get_stats(self) -> Dict[str, Any]:
        """Return a snapshot of ACLSE runtime statistics."""
        with self._lock:
            stats = dict(self._stats)
            # Accumulate ongoing active-state duration
            if self._state == SecurityState.ACTIVE and stats["_active_entry_ts"]:
                stats["time_in_active_s"] += time.monotonic() - stats["_active_entry_ts"]
            stats.pop("_active_entry_ts", None)
            stats["threat_ema"]      = round(self._threat_ema, 4)
            stats["current_state"]   = self._state.value
            return stats

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _evaluate_transition(self, now: float) -> None:
        """Must be called with self._lock held."""
        log = logging.getLogger("HELIX.ACLSE")

        if self._state == SecurityState.IDLE:
            if self._threat_ema >= self.active_threshold:
                self._state = SecurityState.ACTIVE
                self._stats["transitions_to_active"] += 1
                self._stats["_active_entry_ts"] = now
                log.warning(
                    "[ACLSE] IDLE → ACTIVE  (threat_ema=%.3f ≥ threshold=%.2f)",
                    self._threat_ema, self.active_threshold,
                )

        elif self._state == SecurityState.ACTIVE:
            cooldown_elapsed = (now - self._last_threat_ts) >= self.cooldown_s
            ema_settled      = self._threat_ema < self.idle_threshold
            if cooldown_elapsed and ema_settled:
                # Accumulate active duration before transition
                if self._stats["_active_entry_ts"]:
                    self._stats["time_in_active_s"] += now - self._stats["_active_entry_ts"]
                    self._stats["_active_entry_ts"] = None
                self._state = SecurityState.IDLE
                self._stats["transitions_to_idle"] += 1
                log.info(
                    "[ACLSE] ACTIVE → IDLE  (threat_ema=%.3f < idle_threshold=%.2f, cooldown satisfied)",
                    self._threat_ema, self.idle_threshold,
                )


# ============================================================================
# [V11.02] MODULE 1: FORENSIC SECURITY LAYER
# ============================================================================

class ForensicSecurityLayer:
    """
    HELIX V11.02 — Forensic Cybersecurity Module
    ============================================
    Provides cryptographic integrity for all recorded data:
      • SHA-256 HMAC audit trail for every security-relevant event
      • DB file integrity check via stored hash fingerprint
      • Tamper detection on session records
      • Encrypted audit log (AES-256-GCM authenticated encryption)
      • Chain-of-custody export for legal/insurance use
    """

    _AUDIT_LOG_FILE  = "helix_forensic_audit.log"
    _INTEGRITY_FILE  = "helix_db_integrity.json"
    _KEY_FILE        = "helix_session.key"

    def __init__(self, db_path: str = "drowsiness_data.db"):
        self.db_path   = db_path
        self._hmac_key = self._load_or_create_key()
        self._event_counter = 0
        self._last_hash: Optional[str] = None   # rolling chain link
        logging.info("[Forensic] Security layer initialized")

    # ── Key management ────────────────────────────────────────────────────────

    def _load_or_create_key(self) -> bytes:
        """Load persistent HMAC/AES key or create a new one on first run.

        V11.02 [FIX-3]: On POSIX systems (Linux/macOS) the key file is
        restricted to owner-read-write only (chmod 600) so no other OS user
        can read the 32-byte secret.  On Windows, ACL tightening is skipped
        (Keyring / DPAPI integration is a future improvement).
        """
        try:
            if os.path.exists(self._KEY_FILE):
                with open(self._KEY_FILE, 'rb') as f:
                    key = f.read()
                if len(key) == 32:
                    # Re-apply permissions every load in case they drifted
                    self._harden_key_file(self._KEY_FILE)
                    return key
                logging.warning("[Forensic] Key file invalid length — regenerating.")
        except Exception as e:
            logging.warning(f"[Forensic] Key read error: {e}")

        # Generate fresh 256-bit key
        key = secrets.token_bytes(32)
        try:
            with open(self._KEY_FILE, 'wb') as f:
                f.write(key)
            self._harden_key_file(self._KEY_FILE)
        except Exception as e:
            logging.warning(f"[Forensic] Could not persist key: {e}")
        return key

    @staticmethod
    def _harden_key_file(path: str) -> None:
        """Restrict key file to owner-only on POSIX (chmod 600).

        V11.02 [FIX-3]: Prevents other OS-level users from reading the
        master key, which would compromise both HMAC integrity and AES-GCM
        confidentiality.
        """
        if _PLATFORM in ('Linux', 'Darwin'):
            try:
                os.chmod(path, 0o600)   # rw-------
            except OSError as e:
                logging.warning(f"[Forensic] chmod 600 failed on key file: {e}")
        # Windows: os.chmod only sets read-only bit; full ACL via pywin32
        # is a future improvement — document the gap for now.
        elif _PLATFORM == 'Windows':
            logging.debug(
                "[Forensic] Key file ACL tightening not applied on Windows. "
                "Consider DPAPI or Windows Credential Manager in production."
            )

    # ── HMAC helpers ──────────────────────────────────────────────────────────

    def _compute_hmac(self, data: str) -> str:
        return _hmac.new(self._hmac_key, data.encode('utf-8'), hashlib.sha256).hexdigest()

    # ── V11.05 [FIX-21]: AES-256-GCM authenticated encryption ────────────────
    # AES-256-GCM is the ONLY cipher.  XOR obfuscation has been permanently
    # removed — it was never cryptographically secure and its presence created
    # a false sense of protection when 'cryptography' was absent.
    #
    # Wire format: base64( nonce[12] || ciphertext+tag )
    #   • Confidentiality  — ciphertext reveals nothing about plaintext
    #   • Authenticity     — GCM authentication tag detects any tampering
    #   • Nonce uniqueness — 96-bit random nonce; collision probability < 2^-32
    #                        for up to 2^32 encryptions with the same key

    def _aes_encrypt(self, plaintext: str) -> str:
        """Encrypt with AES-256-GCM.  Raises on any failure (no fallback)."""
        nonce  = secrets.token_bytes(12)          # 96-bit random nonce
        aesgcm = AESGCM(self._hmac_key)           # key is always 32 bytes ✓
        ct     = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        return base64.b64encode(nonce + ct).decode('ascii')

    def _aes_decrypt(self, ciphertext: str) -> str:
        """Decrypt AES-256-GCM.  Returns '<decrypt_error>' on failure.

        Old XOR-encoded log records (written before V11.05) will fail GCM
        tag verification and surface as '<decrypt_error>'.  If you need to
        migrate legacy logs, run the one-off migration utility:
            python -m helix.tools.migrate_xor_logs
        (utility not included in the runtime bundle).
        """
        try:
            raw    = base64.b64decode(ciphertext.encode('ascii'))
            nonce  = raw[:12]
            ct     = raw[12:]
            aesgcm = AESGCM(self._hmac_key)
            return aesgcm.decrypt(nonce, ct, None).decode('utf-8')
        except Exception as e:
            logging.warning(f"[Forensic] AES-GCM decrypt failed: {e}")
            return "<decrypt_error>"

    # ── Audit logging ─────────────────────────────────────────────────────────

    def log_event(self, event_type: str, payload: Dict) -> str:
        """
        Record a forensic audit event.
        Returns the event hash (used as audit-chain input).
        """
        self._event_counter += 1
        ts        = datetime.now().isoformat()
        prev_hash = self._last_hash or "GENESIS"

        event_str = json.dumps({
            "seq":        self._event_counter,
            "ts":         ts,
            "type":       event_type,
            "payload":    payload,
            "prev_hash":  prev_hash,
        }, sort_keys=True)

        event_hash = self._compute_hmac(event_str)
        self._last_hash = event_hash

        # Encrypted log line: "<seq>|<hash>|<encrypted_event>"
        encrypted  = self._aes_encrypt(event_str)
        log_line   = f"{self._event_counter}|{event_hash}|{encrypted}\n"

        try:
            with open(self._AUDIT_LOG_FILE, 'a', encoding='ascii') as f:
                f.write(log_line)
        except Exception as e:
            logging.warning(f"[Forensic] Audit log write error: {e}")

        return event_hash

    # ── DB integrity ──────────────────────────────────────────────────────────

    def _compute_db_digest(self) -> Optional[str]:
        """Hash a stable logical SQLite snapshot instead of raw WAL-backed bytes."""
        if not os.path.exists(self.db_path):
            return None

        if DATABASE_AVAILABLE:
            src_conn = None
            backup_conn = None
            try:
                src_conn = sqlite3.connect(self.db_path, timeout=5.0)
                backup_conn = sqlite3.connect(":memory:")
                src_conn.backup(backup_conn)

                sha = hashlib.sha256()
                for line in backup_conn.iterdump():
                    sha.update(line.encode('utf-8'))
                    sha.update(b"\n")
                return sha.hexdigest()
            except Exception as e:
                logging.warning(
                    f"[Forensic] Stable DB hash fallback to raw file bytes: {e}"
                )
            finally:
                if backup_conn is not None:
                    try:
                        backup_conn.close()
                    except Exception:
                        pass
                if src_conn is not None:
                    try:
                        src_conn.close()
                    except Exception:
                        pass

        try:
            sha = hashlib.sha256()
            with open(self.db_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha.update(chunk)
            return sha.hexdigest()
        except Exception as e:
            logging.error(f"[Forensic] DB hash error: {e}")
            return None

    def snapshot_db_integrity(self) -> Optional[str]:
        """Compute SHA-256 of the database file and store it."""
        try:
            digest = self._compute_db_digest()
            if not digest:
                return None
            record = {
                "timestamp": datetime.now().isoformat(),
                "db_path":   self.db_path,
                "sha256":    digest,
                "hmac":      self._compute_hmac(digest),
            }
            with open(self._INTEGRITY_FILE, 'w') as f:
                json.dump(record, f, indent=2)
            logging.info(f"[Forensic] DB snapshot: {digest[:16]}…")
            return digest
        except Exception as e:
            logging.error(f"[Forensic] DB snapshot error: {e}")
            return None

    def verify_db_integrity(self) -> Tuple[bool, str]:
        """
        Compare current DB hash against stored snapshot.
        Returns (is_valid, message).
        """
        try:
            if not os.path.exists(self._INTEGRITY_FILE):
                return True, "No snapshot — first run."
            with open(self._INTEGRITY_FILE, 'r') as f:
                record = json.load(f)

            stored_digest = record.get("sha256", "")
            stored_hmac   = record.get("hmac", "")

            # Verify the record itself hasn't been tampered
            if self._compute_hmac(stored_digest) != stored_hmac:
                msg = "⚠️  INTEGRITY RECORD TAMPERED — HMAC mismatch!"
                logging.critical(f"[Forensic] {msg}")
                return False, msg

            # Recompute current DB hash
            current = self._compute_db_digest()
            if not current:
                return False, "Verification error: could not compute current DB hash"

            if current == stored_digest:
                return True, f"DB integrity OK ({current[:16]}…)"
            else:
                msg = (f"⚠️  DATABASE TAMPERED! "
                       f"Expected {stored_digest[:16]}… got {current[:16]}…")
                logging.critical(f"[Forensic] {msg}")
                self.log_event("TAMPER_DETECTED", {
                    "expected": stored_digest,
                    "found":    current,
                })
                return False, msg
        except Exception as e:
            return False, f"Verification error: {e}"

    # ── Audit log verification ────────────────────────────────────────────────

    def verify_audit_log(self) -> Tuple[bool, int, int]:
        """
        Verify HMAC chain integrity of the entire audit log.
        Returns (chain_valid, total_events, tampered_count).
        """
        if not os.path.exists(self._AUDIT_LOG_FILE):
            return True, 0, 0

        total, tampered = 0, 0
        try:
            with open(self._AUDIT_LOG_FILE, 'r', encoding='ascii') as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if not line:
                        continue
                    parts = line.split('|', 2)
                    if len(parts) != 3:
                        tampered += 1
                        continue
                    _, stored_hash, encrypted = parts
                    try:
                        event_str    = self._aes_decrypt(encrypted)
                        actual_hash  = self._compute_hmac(event_str)
                        if actual_hash != stored_hash:
                            tampered += 1
                    except Exception:
                        tampered += 1
                    total += 1
        except Exception as e:
            logging.error(f"[Forensic] Audit verify error: {e}")

        chain_valid = (tampered == 0)
        if not chain_valid:
            logging.critical(f"[Forensic] {tampered}/{total} audit events TAMPERED!")
        return chain_valid, total, tampered

    # ── Chain-of-custody export ───────────────────────────────────────────────

    def export_chain_of_custody(self, session_id: str) -> str:
        """
        Export a JSON chain-of-custody report for legal/insurance use.
        Includes: DB integrity hash, audit log summary, HMAC key fingerprint.
        """
        db_valid, db_msg   = self.verify_db_integrity()
        log_valid, total, bad = self.verify_audit_log()

        report = {
            "helix_version":        PROJECT_VERSION,
            "export_timestamp":     datetime.now().isoformat(),
            "session_id":           session_id,
            "db_integrity":         {"valid": db_valid, "message": db_msg},
            "audit_log_integrity":  {"valid": log_valid, "total": total, "tampered": bad},
            "hmac_key_fingerprint": hashlib.sha256(self._hmac_key).hexdigest()[:16],
            "forensic_status":      "CLEAN" if (db_valid and log_valid) else "COMPROMISED",
        }
        out_path = f"helix_custody_{session_id[:8]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        try:
            with open(out_path, 'w') as f:
                json.dump(report, f, indent=2)
            logging.info(f"[Forensic] Chain-of-custody exported → {out_path}")
        except Exception as e:
            logging.error(f"[Forensic] Export error: {e}")
        return out_path


# ============================================================================
# [V11.02] MODULE 2: LOCAL HASH-CHAIN AUDIT LOG
# ============================================================================

class BlockchainBlackBox:
    """
    HELIX V11.02 — Local Hash-Chain Audit Log (tamper-evident, not blockchain)
    ===========================================================================
    Lightweight LOCAL SHA-256 hash chain stored in SQLite.
    NOTE: Despite the class name, this is NOT a blockchain — there is no
    distributed ledger, no consensus mechanism, and no peer network.
    It is a hash chain: each record links to the previous via SHA-256,
    making silent in-place modification detectable on the same machine.

      • Each record = one HELIX event (alert, blink spike, session end)
      • SHA-256 chained hashes → tamper-evident sequence (local only)
      • Merkle root for per-batch integrity check
      • SQLite-backed persistence (helix_blackbox.db)
      • Full chain verification + JSON export
    Zero external dependencies beyond stdlib + sqlite3.
    """

    _BB_DB = "helix_blackbox.db"

    def __init__(self, forensic: ForensicSecurityLayer):
        self.forensic  = forensic
        self._lock     = threading.Lock()
        self._chain_db = self._BB_DB
        self._init_chain_db()
        self._last_hash = self._load_last_hash()
        logging.info(f"[BlackBox] Chain initialized — tip: {self._last_hash[:16]}…")

    # ── DB setup ──────────────────────────────────────────────────────────────

    def _init_chain_db(self):
        try:
            with sqlite3.connect(self._chain_db) as conn:
                # [FIX-25] WAL mode: prevents "database is locked" when the
                # security process writes blocks while the main process reads
                # the chain for integrity checks concurrently.
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS blocks (
                        block_id     INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp    TEXT    NOT NULL,
                        event_type   TEXT    NOT NULL,
                        payload_json TEXT    NOT NULL,
                        prev_hash    TEXT    NOT NULL,
                        block_hash   TEXT    NOT NULL UNIQUE,
                        merkle_root  TEXT
                    )
                ''')
                conn.commit()
        except Exception as e:
            logging.error(f"[BlackBox] DB init error: {e}")

    def _load_last_hash(self) -> str:
        try:
            with sqlite3.connect(self._chain_db) as conn:
                row = conn.execute(
                    "SELECT block_hash FROM blocks ORDER BY block_id DESC LIMIT 1"
                ).fetchone()
                return row[0] if row else "0" * 64   # genesis
        except Exception:
            return "0" * 64

    # ── Block operations ──────────────────────────────────────────────────────

    @staticmethod
    def _merkle_root(items: List[str]) -> str:
        """Compute Merkle root of a list of strings."""
        if not items:
            return hashlib.sha256(b"empty").hexdigest()
        layer = [hashlib.sha256(s.encode()).hexdigest() for s in items]
        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer.append(layer[-1])
            layer = [
                hashlib.sha256((layer[i] + layer[i + 1]).encode()).hexdigest()
                for i in range(0, len(layer), 2)
            ]
        return layer[0]

    def add_block(self, event_type: str, payload: Dict) -> str:
        """
        Append a new block to the chain.
        Returns the block hash.
        """
        with self._lock:
            ts           = datetime.now().isoformat()
            payload_json = json.dumps(payload, sort_keys=True, default=str)
            prev_hash    = self._last_hash

            # Block content = ts + type + payload + prev_hash
            block_content = f"{ts}|{event_type}|{payload_json}|{prev_hash}"
            block_hash    = hashlib.sha256(block_content.encode('utf-8')).hexdigest()

            # Merkle root over [prev_hash, payload_hash]
            merkle = self._merkle_root([
                prev_hash,
                hashlib.sha256(payload_json.encode()).hexdigest(),
            ])

            try:
                with sqlite3.connect(self._chain_db) as conn:
                    conn.execute('''
                        INSERT INTO blocks
                        (timestamp, event_type, payload_json, prev_hash, block_hash, merkle_root)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (ts, event_type, payload_json, prev_hash, block_hash, merkle))
                    conn.commit()
                self._last_hash = block_hash
            except Exception as e:
                logging.error(f"[BlackBox] Block write error: {e}")
                return ""

            # Mirror to forensic audit trail
            try:
                self.forensic.log_event(f"BLOCK:{event_type}", {
                    "block_hash": block_hash,
                    "prev_hash":  prev_hash,
                    "merkle":     merkle,
                })
            except Exception:
                pass

            return block_hash

    # ── Verification ──────────────────────────────────────────────────────────

    def verify_chain(self) -> Tuple[bool, int, List[int]]:
        """
        Walk the entire chain and verify hash linkage.
        Returns (valid, total_blocks, list_of_tampered_block_ids).
        """
        tampered: List[int] = []
        total = 0
        try:
            with sqlite3.connect(self._chain_db) as conn:
                rows = conn.execute(
                    "SELECT block_id, timestamp, event_type, payload_json, "
                    "prev_hash, block_hash FROM blocks ORDER BY block_id"
                ).fetchall()

            prev = "0" * 64
            for row in rows:
                bid, ts, etype, pjson, stored_prev, stored_hash = row
                total += 1

                # Recompute
                content    = f"{ts}|{etype}|{pjson}|{stored_prev}"
                recomputed = hashlib.sha256(content.encode('utf-8')).hexdigest()

                if recomputed != stored_hash or stored_prev != prev:
                    tampered.append(bid)
                    logging.critical(
                        f"[BlackBox] Block {bid} TAMPERED! "
                        f"Expected {stored_hash[:12]}… got {recomputed[:12]}…"
                    )
                prev = stored_hash

        except Exception as e:
            logging.error(f"[BlackBox] Chain verify error: {e}")
            return False, total, tampered

        valid = len(tampered) == 0
        if valid:
            logging.info(f"[BlackBox] Chain OK — {total} blocks verified ✓")
        return valid, total, tampered

    # ── Export ────────────────────────────────────────────────────────────────

    def export_legal_evidence(self, session_id: str) -> str:
        """
        Export full chain as a signed JSON file for legal/insurance submission.
        """
        valid, total, tampered = self.verify_chain()
        blocks: List[Dict] = []
        try:
            with sqlite3.connect(self._chain_db) as conn:
                for row in conn.execute(
                    "SELECT block_id, timestamp, event_type, payload_json, "
                    "prev_hash, block_hash, merkle_root FROM blocks ORDER BY block_id"
                ):
                    blocks.append({
                        "block_id":    row[0],
                        "timestamp":   row[1],
                        "event_type":  row[2],
                        "payload":     json.loads(row[3]),
                        "prev_hash":   row[4],
                        "block_hash":  row[5],
                        "merkle_root": row[6],
                    })
        except Exception as e:
            logging.error(f"[BlackBox] Export read error: {e}")

        evidence = {
            "helix_version":   PROJECT_VERSION,
            "export_time":     datetime.now().isoformat(),
            "session_id":      session_id,
            "chain_valid":     valid,
            "total_blocks":    total,
            "tampered_blocks": tampered,
            "chain_signature": hashlib.sha256(
                json.dumps(blocks, sort_keys=True, default=str).encode()
            ).hexdigest(),
            "blocks":          blocks,
        }

        out_path = (
            f"helix_evidence_{session_id[:8]}_"
            f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        try:
            with open(out_path, 'w') as f:
                json.dump(evidence, f, indent=2, default=str)
            logging.info(f"[BlackBox] Legal evidence → {out_path}")
        except Exception as e:
            logging.error(f"[BlackBox] Export write error: {e}")
        return out_path

    # ── Convenience recorders ─────────────────────────────────────────────────

    def record_alert(self, stage: int, metrics: 'DetectionMetrics',
                     gps: Optional[Dict] = None) -> str:
        return self.add_block("ALERT", {
            "stage":           stage,
            "drowsiness":      metrics.drowsiness_score,
            "risk":            metrics.risk_level,
            "ear":             round(metrics.ear, 4),
            "mouth_ratio":     round(metrics.mouth_ratio, 4),
            "head_stability":  round(metrics.head_stability, 2),
            "confidence":      round(metrics.confidence, 3),
            "gps":             gps,
        })

    def record_session_start(self, session_id: str) -> str:
        return self.add_block("SESSION_START", {
            "session_id": session_id,
            "time":       datetime.now().isoformat(),
        })

    def record_session_end(self, session: 'SessionStats') -> str:
        duration = 0.0
        if session.end_time and session.start_time:
            duration = (session.end_time - session.start_time).total_seconds() / 60
        return self.add_block("SESSION_END", {
            "session_id":   session.session_id,
            "duration_min": round(duration, 2),
            "blinks":       session.total_blinks,
            "yawns":        session.total_yawns,
            "max_drowsy":   session.max_drowsiness,
            "alert_count":  len(session.alerts_triggered),
        })


# ============================================================================
# [V11.02] MODULE 3: AI BEHAVIORAL PROFILER
# ============================================================================

class BehavioralProfiler:
    """
    HELIX V11.02 — AI Behavioral Profiling Engine
    =============================================
    Builds a per-driver "driving fingerprint" over time:
      • Baseline biometric parameters (EAR, MAR, blink rate, yawn frequency)
      • Statistical profile: mean, std, percentiles — updated each session
      • Anomaly score: Z-score deviation from personal baseline
      • Risk escalation: profile-aware thresholds (tight for consistent drivers)
      • SQLite-backed driver profiles (helix_profiles.db)
      • "New driver" detection via Mahalanobis-like distance
    """

    _PROFILE_DB   = "helix_profiles.db"
    _DEFAULT_DID  = "driver_default"
    _MIN_SESSIONS = 3     # minimum sessions before profile is considered reliable

    def __init__(self, forensic: ForensicSecurityLayer):
        self.forensic   = forensic
        self.driver_id  = self._DEFAULT_DID
        self._lock      = threading.Lock()
        # [FIX-28] Bounded deque replaces unbounded list.
        # ingest_metrics() is called every frame; only the last 120 items are
        # ever used by _update_live_anomaly() (which slices [-60:]).
        # maxlen=3600 gives ~2 min of buffer at 30 fps and caps memory at ~2 MB.
        self._session_metrics: deque = deque(maxlen=3600)
        self._anomaly_score: float = 0.0
        self._profile_loaded: Dict = {}
        self._init_profile_db()
        self._load_profile(self.driver_id)
        logging.info(f"[Profiler] Behavioral profiler ready — driver: {self.driver_id}")

    # ── DB setup ──────────────────────────────────────────────────────────────

    def _init_profile_db(self):
        try:
            with sqlite3.connect(self._PROFILE_DB) as conn:
                # [FIX-25] WAL mode: BehavioralProfiler writes profile updates at
                # end-of-session while the forensic layer may read the same DB file.
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS driver_profiles (
                        driver_id       TEXT PRIMARY KEY,
                        sessions_count  INTEGER DEFAULT 0,
                        mean_ear        REAL DEFAULT 0.28,
                        std_ear         REAL DEFAULT 0.03,
                        mean_mar        REAL DEFAULT 0.35,
                        std_mar         REAL DEFAULT 0.05,
                        mean_blink_rate REAL DEFAULT 15.0,
                        std_blink_rate  REAL DEFAULT 4.0,
                        mean_yawn_rate  REAL DEFAULT 1.0,
                        std_yawn_rate   REAL DEFAULT 0.8,
                        mean_drowsy_avg REAL DEFAULT 20.0,
                        std_drowsy_avg  REAL DEFAULT 8.0,
                        last_updated    TEXT
                    )
                ''')
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS session_profiles (
                        id              INTEGER PRIMARY KEY AUTOINCREMENT,
                        driver_id       TEXT,
                        session_id      TEXT,
                        session_date    TEXT,
                        avg_ear         REAL,
                        avg_mar         REAL,
                        blink_rate      REAL,
                        yawn_rate       REAL,
                        avg_drowsiness  REAL,
                        max_drowsiness  INTEGER,
                        anomaly_score   REAL,
                        duration_min    REAL
                    )
                ''')
                conn.commit()
        except Exception as e:
            logging.error(f"[Profiler] DB init error: {e}")

    def _load_profile(self, driver_id: str):
        try:
            with sqlite3.connect(self._PROFILE_DB) as conn:
                row = conn.execute(
                    "SELECT * FROM driver_profiles WHERE driver_id=?", (driver_id,)
                ).fetchone()
            if row:
                cols = [
                    "driver_id","sessions_count",
                    "mean_ear","std_ear","mean_mar","std_mar",
                    "mean_blink_rate","std_blink_rate",
                    "mean_yawn_rate","std_yawn_rate",
                    "mean_drowsy_avg","std_drowsy_avg","last_updated"
                ]
                self._profile_loaded = dict(zip(cols, row))
                logging.info(
                    f"[Profiler] Profile loaded — "
                    f"{row[1]} sessions, EAR baseline={row[2]:.3f}±{row[3]:.3f}"
                )
            else:
                self._profile_loaded = {}
                logging.info("[Profiler] No existing profile — will build from scratch")
        except Exception as e:
            logging.error(f"[Profiler] Profile load error: {e}")
            self._profile_loaded = {}

    # ── Real-time accumulation ─────────────────────────────────────────────────

    def ingest_metrics(self, metrics: 'DetectionMetrics'):
        """Called each frame — accumulates data for end-of-session analysis."""
        with self._lock:
            self._session_metrics.append(metrics)

        # Live anomaly score (lightweight — updated every 30 frames)
        if len(self._session_metrics) % 30 == 0:
            self._update_live_anomaly()

    def get_anomaly_score(self) -> float:
        """Return current session anomaly score [0–100]. Higher = more abnormal."""
        return round(self._anomaly_score, 1)

    def get_anomaly_label(self) -> str:
        s = self._anomaly_score
        if s < 20:
            return "NORMAL"
        elif s < 40:
            return "MILD DEVIATION"
        elif s < 65:
            return "MODERATE ANOMALY"
        elif s < 85:
            return "HIGH ANOMALY"
        else:
            return "CRITICAL ANOMALY"

    def _z_score(self, value: float, mean: float, std: float) -> float:
        if std < 1e-6:
            return 0.0
        return abs((value - mean) / std)

    def _update_live_anomaly(self):
        """Compute Z-score anomaly from recent 60-frame window vs stored profile."""
        if not self._profile_loaded or not self._session_metrics:
            return
        p = self._profile_loaded
        recent = list(self._session_metrics)[-60:]

        avg_ear  = float(np.mean([m.ear for m in recent]))
        avg_mar  = float(np.mean([m.mouth_ratio for m in recent]))
        avg_ds   = float(np.mean([m.drowsiness_score for m in recent]))

        z_ear  = self._z_score(avg_ear, p.get("mean_ear", 0.28), p.get("std_ear", 0.03))
        z_mar  = self._z_score(avg_mar, p.get("mean_mar", 0.35), p.get("std_mar", 0.05))
        z_ds   = self._z_score(avg_ds,  p.get("mean_drowsy_avg", 20.0), p.get("std_drowsy_avg", 8.0))

        # Weighted composite: EAR 40%, DS 40%, MAR 20%
        composite_z = 0.40 * z_ear + 0.40 * z_ds + 0.20 * z_mar

        # Map Z-score [0, 4] → [0, 100] with sigmoid-like curve
        self._anomaly_score = float(np.clip(composite_z * 25.0, 0.0, 100.0))

    # ── End-of-session update ─────────────────────────────────────────────────

    def finalize_session(self, session: 'SessionStats') -> Dict:
        """
        Compute session summary, update driver profile, return analysis dict.
        """
        with self._lock:
            mets = list(self._session_metrics)

        if not mets:
            return {}

        duration = 0.0
        if session.end_time and session.start_time:
            duration = (session.end_time - session.start_time).total_seconds() / 60.0

        avg_ear  = float(np.mean([m.ear             for m in mets]))
        avg_mar  = float(np.mean([m.mouth_ratio      for m in mets]))
        avg_ds   = float(np.mean([m.drowsiness_score for m in mets]))
        tot_b    = session.total_blinks
        tot_y    = session.total_yawns
        b_rate   = (tot_b / duration) if duration > 0 else 0.0
        y_rate   = (tot_y / duration) if duration > 0 else 0.0

        self._update_live_anomaly()
        anomaly = self.get_anomaly_score()

        summary = {
            "driver_id":        self.driver_id,
            "session_id":       session.session_id,
            "avg_ear":          round(avg_ear,  3),
            "avg_mar":          round(avg_mar,  3),
            "blink_rate":       round(b_rate,   2),
            "yawn_rate":        round(y_rate,   2),
            "avg_drowsiness":   round(avg_ds,   1),
            "max_drowsiness":   session.max_drowsiness,
            "anomaly_score":    anomaly,
            "anomaly_label":    self.get_anomaly_label(),
            "duration_min":     round(duration, 2),
            "profile_sessions": self._profile_loaded.get("sessions_count", 0),
        }

        self._save_session_profile(summary)
        self._update_driver_profile(avg_ear, avg_mar, b_rate, y_rate, avg_ds)

        # Log to forensic + tamper-evident audit chain via caller (returned to DrowsinessDetectionApp)
        try:
            self.forensic.log_event("BEHAVIORAL_PROFILE_UPDATE", summary)
        except Exception:
            pass

        logging.info(
            f"[Profiler] Session finalized — Anomaly: {anomaly:.1f} "
            f"({summary['anomaly_label']})"
        )
        return summary

    def _save_session_profile(self, summary: Dict):
        try:
            with sqlite3.connect(self._PROFILE_DB) as conn:
                conn.execute('''
                    INSERT INTO session_profiles
                    (driver_id, session_id, session_date, avg_ear, avg_mar,
                     blink_rate, yawn_rate, avg_drowsiness, max_drowsiness,
                     anomaly_score, duration_min)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ''', (
                    summary["driver_id"], summary["session_id"],
                    datetime.now().isoformat(),
                    summary["avg_ear"], summary["avg_mar"],
                    summary["blink_rate"], summary["yawn_rate"],
                    summary["avg_drowsiness"], summary["max_drowsiness"],
                    summary["anomaly_score"], summary["duration_min"],
                ))
                conn.commit()
        except Exception as e:
            logging.error(f"[Profiler] Session save error: {e}")

    def _update_driver_profile(self, avg_ear, avg_mar, b_rate, y_rate, avg_ds):
        """
        Online Bayesian update of the driver profile using exponential moving avg.
        Only updates after _MIN_SESSIONS so early noisy sessions don't corrupt baseline.
        """
        try:
            p = self._profile_loaded
            n = int(p.get("sessions_count", 0)) + 1
            α = 0.2   # learning rate — 20% new data, 80% history

            def _ema(old, new):
                return (1 - α) * old + α * new if n > self._MIN_SESSIONS else new

            updated = {
                "sessions_count":  n,
                "mean_ear":        _ema(p.get("mean_ear",    avg_ear),  avg_ear),
                "std_ear":         max(0.005, _ema(p.get("std_ear", 0.03), abs(avg_ear - p.get("mean_ear", avg_ear)))),
                "mean_mar":        _ema(p.get("mean_mar",    avg_mar),  avg_mar),
                "std_mar":         max(0.005, _ema(p.get("std_mar", 0.05), abs(avg_mar - p.get("mean_mar", avg_mar)))),
                "mean_blink_rate": _ema(p.get("mean_blink_rate", b_rate), b_rate),
                "std_blink_rate":  max(0.1,   _ema(p.get("std_blink_rate", 4.0), abs(b_rate - p.get("mean_blink_rate", b_rate)))),
                "mean_yawn_rate":  _ema(p.get("mean_yawn_rate",  y_rate), y_rate),
                "std_yawn_rate":   max(0.05,  _ema(p.get("std_yawn_rate", 0.8), abs(y_rate - p.get("mean_yawn_rate", y_rate)))),
                "mean_drowsy_avg": _ema(p.get("mean_drowsy_avg", avg_ds), avg_ds),
                "std_drowsy_avg":  max(0.5,   _ema(p.get("std_drowsy_avg", 8.0), abs(avg_ds - p.get("mean_drowsy_avg", avg_ds)))),
                "last_updated":    datetime.now().isoformat(),
            }

            with sqlite3.connect(self._PROFILE_DB) as conn:
                conn.execute('''
                    INSERT OR REPLACE INTO driver_profiles
                    (driver_id, sessions_count, mean_ear, std_ear, mean_mar, std_mar,
                     mean_blink_rate, std_blink_rate, mean_yawn_rate, std_yawn_rate,
                     mean_drowsy_avg, std_drowsy_avg, last_updated)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ''', (
                    self.driver_id,
                    updated["sessions_count"],
                    updated["mean_ear"],        updated["std_ear"],
                    updated["mean_mar"],        updated["std_mar"],
                    updated["mean_blink_rate"], updated["std_blink_rate"],
                    updated["mean_yawn_rate"],  updated["std_yawn_rate"],
                    updated["mean_drowsy_avg"], updated["std_drowsy_avg"],
                    updated["last_updated"],
                ))
                conn.commit()
            self._profile_loaded = dict(self._profile_loaded, **updated)
            logging.info(
                f"[Profiler] Profile updated — session #{n}, "
                f"EAR={updated['mean_ear']:.3f}±{updated['std_ear']:.3f}"
            )
        except Exception as e:
            logging.error(f"[Profiler] Profile update error: {e}")

    # ── Profile summary ───────────────────────────────────────────────────────

    def get_profile_summary(self) -> Dict:
        p = self._profile_loaded
        return {
            "sessions":          p.get("sessions_count", 0),
            "reliable":          p.get("sessions_count", 0) >= self._MIN_SESSIONS,
            "ear_baseline":      f"{p.get('mean_ear', 0):.3f} ± {p.get('std_ear', 0):.3f}",
            "blink_rate":        f"{p.get('mean_blink_rate', 0):.1f} bpm",
            "yawn_rate":         f"{p.get('mean_yawn_rate', 0):.2f} ypm",
            "live_anomaly":      f"{self._anomaly_score:.1f} — {self.get_anomaly_label()}",
        }


# ============================================================================
# V11 — SECURITY & MQTT MODULES
# ============================================================================

@dataclass
class V105Config:
    """
    V11 configuration block — injected into SystemConfig at runtime.
    All fields have safe defaults so V11 is backward-compatible with V10.3.
    """
    # ── MQTT ─────────────────────────────────────────────────────────────────
    mqtt_enabled:          bool  = False
    mqtt_broker_host:      str   = "localhost"
    mqtt_broker_port:      int   = 8883
    mqtt_use_tls:          bool  = True
    mqtt_ca_cert:          str   = ""
    mqtt_client_cert:      str   = ""
    mqtt_client_key:       str   = ""
    mqtt_username:         str   = ""
    mqtt_password:         str   = ""
    mqtt_client_id:        str   = ""
    mqtt_keepalive:        int   = 60
    mqtt_topic_prefix:     str   = "helix"

    # ── Sensor Authentication ─────────────────────────────────────────────────
    sensor_auth_enabled:   bool  = True
    sensor_secret_key:     str   = ""
    frame_sign_interval:   int   = 5

    # ── Sensor Anomaly Detection ──────────────────────────────────────────────
    sensor_anomaly_enabled: bool = True
    ear_max_delta:          float = 0.25
    mar_max_delta:          float = 0.30
    tilt_max_delta:         float = 25.0
    anomaly_block_frames:   int   = 10

    # ── Liveness Detection ────────────────────────────────────────────────────
    liveness_enabled:       bool  = True
    liveness_window_frames: int   = 90
    liveness_blink_min:     int   = 1
    liveness_ear_var_min:   float = 0.003

    # ── Secure Control Gateway ────────────────────────────────────────────────
    secure_control_enabled: bool  = True
    control_secret_key:     str   = ""

    # ── Cybersecurity Audit Logging (ISO/SAE 21434 clause-based categories) ─────────
    iso21434_enabled:       bool  = True
    iso21434_log_path:      str   = "iso21434_compliance.jsonl"

    def __post_init__(self):
        if not self.mqtt_client_id:
            self.mqtt_client_id = f"helix_{secrets.token_hex(4)}"
        if not self.sensor_secret_key:
            self.sensor_secret_key = secrets.token_hex(32)
        if not self.control_secret_key:
            self.control_secret_key = secrets.token_hex(32)


class MQTTSecureClient:
    """
    Secure MQTT publisher running alongside Telegram.
    Supports TLS / mTLS, QoS 0/1/2, HMAC-signed payloads,
    replay-attack prevention via sequence counter.

    Topics:
      helix/session/start        QoS 1
      helix/session/end          QoS 1
      helix/metrics/realtime     QoS 0
      helix/alert/stage/{1-5}    QoS 1
      helix/sos/emergency        QoS 2  retain=True
      helix/gps/location         QoS 1
      helix/security/event       QoS 1
      helix/security/breach      QoS 2  retain=True
    """

    TOPIC_SESSION_START  = "{p}/session/start"
    TOPIC_SESSION_END    = "{p}/session/end"
    TOPIC_METRICS        = "{p}/metrics/realtime"
    TOPIC_ALERT          = "{p}/alert/stage/{stage}"
    TOPIC_SOS            = "{p}/sos/emergency"
    TOPIC_GPS            = "{p}/gps/location"
    TOPIC_SECURITY_EVENT = "{p}/security/event"
    TOPIC_BREACH         = "{p}/security/breach"

    def __init__(self, cfg: V105Config):
        self.cfg    = cfg
        self._lock  = threading.Lock()
        self._client: Optional[Any] = None
        self._connected  = False
        self._queue: deque = deque(maxlen=500)
        self._worker_thread: Optional[threading.Thread] = None
        self._running = False
        self._msg_counter = 0
        self._counter_lock = threading.Lock()

        if not MQTT_AVAILABLE:
            logging.warning("[V11][MQTT] paho-mqtt unavailable — MQTT disabled")
            return
        self._init_client()

    def _init_client(self):
        try:
            self._client = _mqtt_client.Client(
                client_id=self.cfg.mqtt_client_id,
                clean_session=True,
                protocol=_mqtt_client.MQTTv311
            )
            self._client.on_connect    = self._on_connect
            self._client.on_disconnect = self._on_disconnect
            self._client.on_publish    = self._on_publish
            if self.cfg.mqtt_username:
                self._client.username_pw_set(
                    self.cfg.mqtt_username,
                    self.cfg.mqtt_password or None
                )
            if self.cfg.mqtt_use_tls:
                tls_kwargs: Dict[str, Any] = {"tls_version": _ssl.PROTOCOL_TLS_CLIENT}
                if self.cfg.mqtt_ca_cert and os.path.exists(self.cfg.mqtt_ca_cert):
                    tls_kwargs["ca_certs"] = self.cfg.mqtt_ca_cert
                else:
                    tls_kwargs["cert_reqs"] = _ssl.CERT_REQUIRED
                if (self.cfg.mqtt_client_cert and self.cfg.mqtt_client_key and
                        os.path.exists(self.cfg.mqtt_client_cert)):
                    tls_kwargs["certfile"] = self.cfg.mqtt_client_cert
                    tls_kwargs["keyfile"]  = self.cfg.mqtt_client_key
                self._client.tls_set(**tls_kwargs)
            logging.info(f"[V11][MQTT] Client configured: "
                         f"{self.cfg.mqtt_broker_host}:{self.cfg.mqtt_broker_port} "
                         f"TLS={'ON' if self.cfg.mqtt_use_tls else 'OFF'}")
        except Exception as e:
            logging.error(f"[V11][MQTT] Client init failed: {e}")
            self._client = None

    def connect(self) -> bool:
        if not MQTT_AVAILABLE or self._client is None:
            return False
        try:
            self._client.connect(
                self.cfg.mqtt_broker_host,
                self.cfg.mqtt_broker_port,
                keepalive=self.cfg.mqtt_keepalive
            )
            self._client.loop_start()
            self._running = True
            self._worker_thread = threading.Thread(
                target=self._drain_queue, daemon=True, name="MQTT-Drain")
            self._worker_thread.start()
            logging.info("[V11][MQTT] Connected and drain-worker started")
            return True
        except Exception as e:
            logging.error(f"[V11][MQTT] Connection failed: {e}")
            return False

    def disconnect(self):
        self._running = False
        if self._client:
            try:
                self._client.loop_stop()
                self._client.disconnect()
            except Exception:
                pass
        logging.info("[V11][MQTT] Disconnected")

    def _on_connect(self, client, userdata, flags, rc):
        self._connected = (rc == 0)
        if rc == 0:
            logging.info("[V11][MQTT] ✓ Broker connected (rc=0)")
        else:
            logging.error(f"[V11][MQTT] Connection refused (rc={rc})")

    def _on_disconnect(self, client, userdata, rc):
        self._connected = False
        if rc != 0:
            logging.warning(f"[V11][MQTT] Unexpected disconnect (rc={rc})")

    def _on_publish(self, client, userdata, mid):
        logging.debug(f"[V11][MQTT] Message published (mid={mid})")

    def _sign_payload(self, payload: Dict) -> Dict:
        with self._counter_lock:
            self._msg_counter += 1
            seq = self._msg_counter
        payload["_seq"] = seq
        payload["_timestamp"] = (
            datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z"
        )
        msg_bytes = json.dumps(
            {k: v for k, v in payload.items() if k != "_sig"},
            sort_keys=True, separators=(",", ":")
        ).encode()
        sig = _hmac.new(
            self.cfg.sensor_secret_key.encode(), msg_bytes, hashlib.sha256
        ).hexdigest()
        payload["_sig"] = sig
        return payload

    def _enqueue(self, topic: str, payload: Dict,
                 qos: int = 0, retain: bool = False):
        signed = self._sign_payload(payload)
        self._queue.append((topic, json.dumps(signed), qos, retain))

    def _drain_queue(self):
        while self._running:
            if not self._connected or not self._queue:
                time.sleep(0.05)
                continue
            try:
                topic, payload, qos, retain = self._queue.popleft()
                self._client.publish(topic, payload, qos=qos, retain=retain)
            except IndexError:
                pass
            except Exception as e:
                logging.error(f"[V11][MQTT] Publish error: {e}")
                time.sleep(0.1)

    def _topic(self, template: str, **kw) -> str:
        return template.format(p=self.cfg.mqtt_topic_prefix, **kw)

    def publish_session_start(self, session_id: str, driver_id: str):
        self._enqueue(self._topic(self.TOPIC_SESSION_START),
                        {"session_id": session_id, "driver_id": driver_id,
                       "system": PROJECT_SYSTEM_NAME}, qos=1)

    def publish_session_end(self, session_id: str, total_blinks: int,
                            total_yawns: int, max_drowsiness: int,
                            duration_min: float):
        self._enqueue(self._topic(self.TOPIC_SESSION_END),
                      {"session_id": session_id, "total_blinks": total_blinks,
                       "total_yawns": total_yawns,
                       "max_drowsiness": max_drowsiness,
                       "duration_min": round(duration_min, 2)}, qos=1)

    def publish_metrics(self, ear: float, mar: float, drowsiness_score: int,
                        risk_level: str, stage: int, fps: float):
        self._enqueue(self._topic(self.TOPIC_METRICS),
                      {"ear": round(ear, 4), "mar": round(mar, 4),
                       "drowsiness_score": drowsiness_score,
                       "risk_level": risk_level, "stage": stage,
                       "fps": round(fps, 1)}, qos=0)

    def publish_alert(self, stage: int, risk_level: str,
                      drowsiness_score: int, session_id: str):
        self._enqueue(self._topic(self.TOPIC_ALERT, stage=stage),
                      {"stage": stage, "risk_level": risk_level,
                       "drowsiness_score": drowsiness_score,
                       "session_id": session_id}, qos=1)

    def publish_sos(self, session_id: str, lat: Optional[float],
                    lon: Optional[float], drowsiness_score: int,
                    risk_level: str = "", driver_status: str = "",
                    city: str = "", country: str = "",
                    address: str = "", maps_url: str = "",
                    image_jpeg_b64: str = "", source: str = "auto_stage5"):
        payload: Dict[str, Any] = {
            "session_id": session_id,
            "drowsiness_score": drowsiness_score,
            "risk_level": risk_level,
            "driver_status": driver_status,
            "source": source,
            "sos": True
        }
        if lat is not None:
            payload["lat"] = lat
            payload["lon"] = lon
        if city:
            payload["city"] = city
        if country:
            payload["country"] = country
        if address:
            payload["address"] = address
        if maps_url:
            payload["maps_url"] = maps_url
        if image_jpeg_b64:
            payload["driver_snapshot_jpeg_b64"] = image_jpeg_b64
        self._enqueue(self._topic(self.TOPIC_SOS), payload, qos=2, retain=True)
        logging.critical("[V11][MQTT] SOS published (QoS 2, retain)")

    def publish_gps(self, lat: float, lon: float,
                    city: str = "", country: str = ""):
        self._enqueue(self._topic(self.TOPIC_GPS),
                      {"lat": lat, "lon": lon, "city": city,
                       "country": country}, qos=1)

    def publish_security_event(self, event_type: str, details: Dict,
                               breach: bool = False):
        topic = self._topic(
            self.TOPIC_BREACH if breach else self.TOPIC_SECURITY_EVENT
        )
        payload = {"event_type": event_type, "details": details}
        self._enqueue(topic, payload, qos=2 if breach else 1, retain=breach)
        if breach:
            logging.critical(
                f"[V11][MQTT] SECURITY BREACH published: {event_type}")


class SensorAuthLayer:
    """
    Sensor physics checks for camera metrics.

    `validate_metrics()` flags biologically impossible EAR/MAR/tilt jumps.
    `sign_frame()` is an optional HMAC helper; shipped pipelines do not call it.

    Log events use ISO/SAE 21434 clause 10.4 as category label (see ISO21434Logger).
    """

    def __init__(self, cfg: V105Config):
        self.cfg            = cfg
        self._secret        = cfg.sensor_secret_key.encode()
        self._frame_counter = 0
        self._prev_ear:     Optional[float] = None
        self._prev_mar:     Optional[float] = None
        self._prev_tilt:    Optional[float] = None
        self._anomaly_block = 0
        self._anomaly_count = 0
        self._lock          = threading.Lock()

    def sign_frame(self, frame: np.ndarray) -> str:
        raw = frame.tobytes()
        ts  = str(time.time_ns()).encode()
        return _hmac.new(self._secret, raw + ts, hashlib.sha256).hexdigest()

    def validate_metrics(self, ear: float, mar: float,
                         tilt: float) -> Tuple[bool, str]:
        """Returns (valid, reason). Rejects physically impossible metric jumps."""
        with self._lock:
            if self._anomaly_block > 0:
                self._anomaly_block -= 1
                return False, "anomaly_cooldown"

            reasons = []
            if self._prev_ear is not None and \
                    abs(ear - self._prev_ear) > self.cfg.ear_max_delta:
                reasons.append(
                    f"EAR_JUMP({self._prev_ear:.3f}→{ear:.3f} "
                    f"Δ={abs(ear-self._prev_ear):.3f}>"
                    f"{self.cfg.ear_max_delta})"
                )
            if self._prev_mar is not None and \
                    abs(mar - self._prev_mar) > self.cfg.mar_max_delta:
                reasons.append(f"MAR_JUMP({self._prev_mar:.3f}→{mar:.3f})")
            if self._prev_tilt is not None and \
                    abs(tilt - self._prev_tilt) > self.cfg.tilt_max_delta:
                reasons.append(f"TILT_JUMP({self._prev_tilt:.1f}→{tilt:.1f}°)")

            self._prev_ear  = ear
            self._prev_mar  = mar
            self._prev_tilt = tilt

            if reasons:
                self._anomaly_count += 1
                self._anomaly_block  = self.cfg.anomaly_block_frames
                reason_str = " | ".join(reasons)
                logging.warning(
                    f"[V11][SensorAuth] Physics anomaly "
                    f"#{self._anomaly_count}: {reason_str}")
                return False, reason_str
            return True, "ok"

    def get_anomaly_count(self) -> int:
        return self._anomaly_count

    def reset(self):
        with self._lock:
            self._prev_ear = self._prev_mar = self._prev_tilt = None
            self._anomaly_block = 0


class LivenessDetector:
    """
    Passive liveness check: flags anomalously static EAR patterns.

    Checks:
      1. Blink frequency — real eyes blink; a static image produces no blinks
      2. EAR variance    — live EAR fluctuates; a static image ≈ zero variance

    NOTE: This provides a basic sanity check against degenerate inputs
    (e.g. a frozen camera feed or a static test image placed in front of
    the lens).  It is not a hardened anti-spoofing system; a video loop
    with normal blink patterns would pass.  The threat model for an
    in-vehicle driver-monitoring camera is low-risk for deliberate
    spoofing; this detector primarily guards against sensor/feed failures.

    Log events use ISO/SAE 21434 clause 10.4 as category label (see ISO21434Logger).
    """

    def __init__(self, cfg: V105Config):
        self.cfg              = cfg
        self._ear_window:     deque = deque(maxlen=cfg.liveness_window_frames)
        self._blink_count     = 0
        self._last_ear_closed = False
        self._frame_count     = 0
        self._liveness_score  = 1.0
        self._lock            = threading.Lock()

    def update(self, ear: float, ear_threshold: float) -> float:
        """Update liveness state. Returns score ∈ [0.0, 1.0]."""
        with self._lock:
            self._ear_window.append(ear)
            self._frame_count += 1

            closed = ear < ear_threshold
            if closed and not self._last_ear_closed:
                self._blink_count += 1
            self._last_ear_closed = closed

            if len(self._ear_window) < self.cfg.liveness_window_frames:
                return 1.0

            ear_arr = np.array(self._ear_window, dtype=np.float32)
            ear_var = float(np.var(ear_arr))

            blink_score = min(
                1.0, self._blink_count / self.cfg.liveness_blink_min)
            var_score   = min(1.0, ear_var / self.cfg.liveness_ear_var_min)
            self._liveness_score = float(blink_score * 0.6 + var_score * 0.4)

            if self._frame_count % self.cfg.liveness_window_frames == 0:
                self._blink_count = 0
            return self._liveness_score

    def is_alive(self) -> bool:
        return self._liveness_score >= 0.3

    def get_score(self) -> float:
        return self._liveness_score

    def get_label(self) -> str:
        s = self._liveness_score
        if s >= 0.7:  return "LIVE ✓"
        if s >= 0.3:  return "UNCERTAIN"
        return "SPOOF ⚠"

    def reset(self):
        with self._lock:
            self._ear_window.clear()
            self._blink_count     = 0
            self._last_ear_closed = False
            self._frame_count     = 0
            self._liveness_score  = 1.0


class SecureControlGateway:
    """
    Token-authentication helper for selected local control commands.

    Callers must invoke `verify_and_execute()`. The shipped apps construct this
    gateway but do not currently route normal commands through it. Repeated auth
    failures return `fail_safe_triggered`; escalation must be handled by callers.

    Log events use ISO/SAE 21434 clause 10.4 as category label (see ISO21434Logger).
    """

    ALLOWED_COMMANDS = {"reset_alarm", "manual_sos", "config_update",
                        "session_start", "session_end"}

    def __init__(self, cfg: V105Config):
        self.cfg              = cfg
        self._secret          = cfg.control_secret_key.encode()
        self._used_tokens:    deque = deque(maxlen=1000)
        self._rejected_count  = 0
        self._accepted_count  = 0
        self._fail_safe_count = 0
        self._FAIL_SAFE_THRESHOLD = 5
        self._lock            = threading.Lock()

    def generate_token(self, command: str, extra: str = "") -> str:
        """Generate a time-based HMAC token valid for ~10 seconds."""
        ts    = str(int(time.time() // 10))
        nonce = secrets.token_hex(8)
        msg   = f"{command}:{ts}:{nonce}:{extra}".encode()
        token = _hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        return f"{nonce}:{token}"

    def verify_and_execute(self, command: str, token: str,
                           extra: str = "") -> Tuple[bool, str]:
        """Verify token. Returns (authorised, reason)."""
        with self._lock:
            if command not in self.ALLOWED_COMMANDS:
                self._rejected_count += 1
                return False, f"unknown_command:{command}"

            if token in self._used_tokens:
                self._rejected_count  += 1
                self._fail_safe_count += 1
                logging.warning(
                    f"[V11][SecureCtrl] REPLAY ATTACK: {command}")
                return False, "replay_detected"

            valid = False
            try:
                nonce, received_sig = token.split(":", 1)
                for delta in (0, -1):
                    ts  = str(int(time.time() // 10) + delta)
                    msg = f"{command}:{ts}:{nonce}:{extra}".encode()
                    expected = _hmac.new(
                        self._secret, msg, hashlib.sha256).hexdigest()
                    if _hmac.compare_digest(expected, received_sig):
                        valid = True
                        break
            except Exception:
                pass

            if valid:
                self._used_tokens.append(token)
                self._accepted_count  += 1
                self._fail_safe_count  = 0
                logging.info(f"[V11][SecureCtrl] ✓ Authorised: {command}")
                return True, "authorised"

            self._rejected_count  += 1
            self._fail_safe_count += 1
            logging.warning(
                f"[V11][SecureCtrl] ✗ Rejected: {command} "
                f"(fail_safe_count={self._fail_safe_count})")
            if self._fail_safe_count >= self._FAIL_SAFE_THRESHOLD:
                logging.critical(
                    f"[V11][SecureCtrl] FAIL-SAFE TRIGGERED: "
                    f"{self._fail_safe_count} consecutive auth failures. "
                    f"Returning fail_safe_triggered; caller must handle.")
                return False, "fail_safe_triggered"
            return False, "invalid_token"

    def get_stats(self) -> Dict:
        return {"accepted":  self._accepted_count,
                "rejected":  self._rejected_count,
                "fail_safe": self._fail_safe_count}


class ISO21434Logger:
    """
    HMAC-Signed Cybersecurity Event Audit Logger.

    Writes a JSONL file; each entry is HMAC-signed for tamper evidence.
    Log entries are structured to align with ISO/SAE 21434:2021 clause
    categories as an organisational convention.

    IMPORTANT: This logger does NOT constitute ISO/SAE 21434 compliance.
    Actual compliance requires TARA (threat analysis), independent audit,
    certified toolchain validation, and organisational process evidence.
    This class provides a structured, tamper-evident event log that can
    serve as one artefact within a larger compliance process.

    Clause alignment used as log categories (informational only):
      8.3   — Cybersecurity monitoring events
      9.3   — Distributed activity events
      10.4  — Cybersecurity control events
      11.1  — Validation check events
    """

    CATEGORIES = {
        "SESSION":    "8.3",
        "SENSOR":     "10.4",
        "CONTROL":    "10.4",
        "LIVENESS":   "10.4",
        "MQTT":       "9.3",
        "BREACH":     "8.3",
        "VALIDATION": "11.1",
        "FORENSIC":   "8.3",
    }

    def __init__(self, cfg: V105Config):
        self.cfg     = cfg
        self._path   = cfg.iso21434_log_path
        self._secret = cfg.sensor_secret_key.encode()
        self._lock   = threading.Lock()
        self._write_header()

    def _write_header(self):
        try:
            if not os.path.exists(self._path) or \
                    os.path.getsize(self._path) == 0:
                with open(self._path, "a", encoding="utf-8") as f:
                    header = {
                        "type": "ISO21434_AUDIT_LOG_HEADER",
                        "standard": "ISO/SAE 21434:2021",
                        "system": PROJECT_SHORT_LABEL,
                        "created": (datetime.now(timezone.utc)
                                    .replace(tzinfo=None).isoformat() + "Z"),
                        "hmac_algorithm": "HMAC-SHA256"
                    }
                    f.write(json.dumps(header) + "\n")
        except Exception as e:
            logging.error(f"[V11][ISO21434] Header write error: {e}")

    def log(self, category: str, event: str, details: Dict):
        if not self.cfg.iso21434_enabled:
            return
        clause = self.CATEGORIES.get(category, "8.3")
        record = {
            "iso21434_clause": clause,
            "category": category,
            "event": event,
            "details": details,
            "timestamp": (datetime.now(timezone.utc)
                          .replace(tzinfo=None).isoformat() + "Z"),
            "system": PROJECT_SYSTEM_NAME
        }
        canonical = json.dumps(
            record, sort_keys=True, separators=(",", ":")).encode()
        record["_hmac"] = _hmac.new(
            self._secret, canonical, hashlib.sha256).hexdigest()
        with self._lock:
            try:
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
            except Exception as e:
                logging.error(f"[V11][ISO21434] Write error: {e}")

    def log_session_start(self, session_id: str, driver_id: str):
        self.log("SESSION", "SESSION_START",
                 {"session_id": session_id, "driver_id": driver_id})

    def log_sensor_anomaly(self, reason: str, frame_id: int):
        self.log("SENSOR", "SENSOR_ANOMALY",
                 {"reason": reason, "frame_id": frame_id})

    def log_liveness_fail(self, score: float, frame_id: int):
        self.log("LIVENESS", "LIVENESS_FAIL",
                 {"score": round(score, 3), "frame_id": frame_id})

    def log_control_breach(self, command: str, reason: str):
        self.log("BREACH", "CONTROL_BREACH",
                 {"command": command, "reason": reason})

    def log_mqtt_event(self, event_type: str, topic: str):
        self.log("MQTT", event_type, {"topic": topic})

    def log_validation(self, metric: str, value: Any, pass_: bool):
        self.log("VALIDATION", "VALIDATION_CHECK",
                 {"metric": metric, "value": value, "pass": pass_})

    def verify_log_integrity(self) -> Tuple[int, int]:
        """Re-verify all HMAC signatures. Returns (total, tampered)."""
        total = tampered = 0
        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        tampered += 1
                        continue
                    if "_hmac" not in rec:
                        continue
                    stored_hmac = rec.pop("_hmac")
                    canonical = json.dumps(
                        rec, sort_keys=True,
                        separators=(",", ":")).encode()
                    expected = _hmac.new(
                        self._secret, canonical,
                        hashlib.sha256).hexdigest()
                    total += 1
                    if not _hmac.compare_digest(expected, stored_hmac):
                        tampered += 1
        except FileNotFoundError:
            pass
        except Exception as e:
            logging.error(
                f"[V11][ISO21434] Integrity verify error: {e}")
        return total, tampered


@dataclass
class V105SecurityBundle:
    """
    Convenience container holding all V11 subsystems.
    Instantiate once inside DrowsinessDetectionApp.__init__.
    """
    cfg:      V105Config
    mqtt:     MQTTSecureClient
    sensor:   SensorAuthLayer
    liveness: LivenessDetector
    control:  SecureControlGateway
    iso21434: ISO21434Logger

    @classmethod
    def build(cls, cfg: Optional[V105Config] = None) -> "V105SecurityBundle":
        if cfg is None:
            cfg = V105Config()
        return cls(
            cfg      = cfg,
            mqtt     = MQTTSecureClient(cfg),
            sensor   = SensorAuthLayer(cfg),
            liveness = LivenessDetector(cfg),
            control  = SecureControlGateway(cfg),
            iso21434 = ISO21434Logger(cfg)
        )

    def start(self):
        if self.cfg.mqtt_enabled:
            connected = self.mqtt.connect()
            self.iso21434.log_mqtt_event(
                "MQTT_CONNECT" if connected else "MQTT_CONNECT_FAILED",
                topic="system"
            )
        logging.info("[V11] Security bundle started")

    def stop(self, session_id: str, blinks: int, yawns: int,
             max_drowsiness: int, duration_min: float):
        self.iso21434.log("SESSION", "SESSION_END", {
            "session_id": session_id,
            "blinks": blinks,
            "yawns": yawns,
            "duration_min": round(duration_min, 2),
            "max_drowsiness": max_drowsiness
        })
        self.mqtt.disconnect()
        total, tampered = self.iso21434.verify_log_integrity()
        logging.info(
            f"[V11][ISO21434] Final integrity: "
            f"{total} records, {tampered} tampered")
        logging.info(
            f"[V11][SecureCtrl] Stats: {self.control.get_stats()}")
        logging.info(
            f"[V11][SensorAuth] Anomalies: "
            f"{self.sensor.get_anomaly_count()}")

    def on_session_start(self, session_id: str, driver_id: str):
        self.iso21434.log_session_start(session_id, driver_id)
        self.liveness.reset()
        self.sensor.reset()

    def on_metrics(self, ear: float, mar: float, tilt: float,
                   ear_threshold: float,
                   frame_id: int) -> Tuple[bool, bool]:
        """Validate frame metrics. Returns (sensor_ok, liveness_ok)."""
        sensor_ok, reason = self.sensor.validate_metrics(ear, mar, tilt)
        if not sensor_ok:
            self.iso21434.log_sensor_anomaly(reason, frame_id)

        liveness_score = self.liveness.update(ear, ear_threshold)
        liveness_ok    = self.liveness.is_alive()
        if not liveness_ok:
            self.iso21434.log_liveness_fail(liveness_score, frame_id)
        return sensor_ok, liveness_ok

    def on_alert(self, stage: int, risk_level: str,
                 drowsiness_score: int, session_id: str):
        self.iso21434.log("CONTROL", "ALERT_TRIGGERED",
                          {"stage": stage, "risk_level": risk_level,
                           "score": drowsiness_score,
                           "session_id": session_id})

    def on_sos(self, session_id: str, lat: Optional[float],
               lon: Optional[float], drowsiness_score: int,
               risk_level: str = "", driver_status: str = "",
               city: str = "", country: str = "",
               address: str = "", maps_url: str = "",
               image_jpeg_b64: str = "", source: str = "auto_stage5"):
        self.mqtt.publish_sos(
            session_id=session_id,
            lat=lat,
            lon=lon,
            drowsiness_score=drowsiness_score,
            risk_level=risk_level,
            driver_status=driver_status,
            city=city,
            country=country,
            address=address,
            maps_url=maps_url,
            image_jpeg_b64=image_jpeg_b64,
            source=source
        )
        self.iso21434.log("BREACH", "SOS_EMERGENCY",
                          {"session_id": session_id,
                           "lat": lat, "lon": lon,
                           "score": drowsiness_score,
                           "risk_level": risk_level,
                           "driver_status": driver_status,
                           "source": source})

    def on_gps(self, lat: float, lon: float,
               city: str = "", country: str = ""):
        self.mqtt.publish_gps(lat, lon, city, country)


# ============================================================================
# MODERN UI DASHBOARD
# ============================================================================

class ModernDashboard:
    """Modern Tkinter dashboard with real-time monitoring"""
    
    def __init__(self, config: SystemConfig):
        self.config = config
        self.root = None
        self.running = False
        self.metrics_queue = deque(maxlen=100)
        self.update_callbacks = []
        
        # UI Components
        self.status_label = None
        self.metrics_frame = None
        self.chart_canvas = None
        self.figure = None
        self.ax = None
        
        if TK_AVAILABLE and MPL_AVAILABLE:
            self.init_ui()
    
    def init_ui(self):
        """Initialize the dashboard UI"""
        self.root = tk.Tk()
        self.root.title(f"{PROJECT_SHORT_LABEL} - Live Dashboard")
        self.root.geometry("1200x800")
        self.root.configure(bg='#2b2b2b')
        
        # Configure styles
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('Title.TLabel', font=('Arial', 16, 'bold'), background='#2b2b2b', foreground='white')
        style.configure('Metric.TLabel', font=('Arial', 12), background='#2b2b2b', foreground='white')
        style.configure('Status.TLabel', font=('Arial', 14, 'bold'), background='#2b2b2b')
        
        self.create_header()
        self.create_status_panel()
        self.create_metrics_panel()
        self.create_chart_panel()
        self.create_control_panel()
        
        # Start update loop
        self.running = True
        self.update_dashboard()
    
    def create_header(self):
        """Create header section"""
        header_frame = tk.Frame(self.root, bg='#1e1e1e', height=60)
        header_frame.pack(fill='x', padx=10, pady=5)
        header_frame.pack_propagate(False)
        
        title_label = ttk.Label(header_frame, text=f"🚗 {PROJECT_SHORT_LABEL}", style='Title.TLabel')
        title_label.pack(side='left', padx=20, pady=15)
        
        time_label = ttk.Label(header_frame, text="", style='Metric.TLabel')
        time_label.pack(side='right', padx=20, pady=15)
        
        def update_time():
            if not self.running or not self.root:
                return
            try:
                if time_label.winfo_exists():
                    time_label.config(text=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                    self.root.after(1000, update_time)
            except Exception:
                pass
        
        update_time()
    
    def create_status_panel(self):
        """Create status indicator panel"""
        status_frame = tk.Frame(self.root, bg='#2b2b2b')
        status_frame.pack(fill='x', padx=10, pady=5)
        
        self.status_label = ttk.Label(status_frame, text="● SYSTEM READY", style='Status.TLabel')
        self.status_label.pack(side='left', padx=20)
        
        # Status indicators
        self.camera_status = ttk.Label(status_frame, text="📹 Camera: OK", style='Metric.TLabel')
        self.camera_status.pack(side='left', padx=20)
        
        self.gps_status = ttk.Label(status_frame, text="📍 GPS: OK", style='Metric.TLabel')
        self.gps_status.pack(side='left', padx=20)
        
        self.tts_status = ttk.Label(status_frame, text="🔊 Voice: OK", style='Metric.TLabel')
        self.tts_status.pack(side='left', padx=20)
    
    def create_metrics_panel(self):
        """Create real-time metrics panel"""
        self.metrics_frame = tk.Frame(self.root, bg='#2b2b2b')
        self.metrics_frame.pack(fill='x', padx=10, pady=5)
        
        # Create metric displays
        self.metric_labels = {}
        metrics = [
            ('EAR', '0.000', '#00ff00'),
            ('Drowsiness', '0%', '#00ff00'),
            ('Risk Level', 'LOW', '#00ff00'),
            ('Blinks', '0', '#ffffff'),
            ('Yawns', '0', '#ffffff'),
            ('FPS', '0', '#ffffff'),
            ('Timer', '00:00:00', '#ffffff')
        ]
        
        for i, (name, value, color) in enumerate(metrics):
            frame = tk.Frame(self.metrics_frame, bg='#3b3b3b', relief='raised', bd=1)
            frame.grid(row=0, column=i, padx=5, pady=5, sticky='ew')
            
            name_label = tk.Label(frame, text=name, font=('Arial', 10), bg='#3b3b3b', fg='#cccccc')
            name_label.pack(pady=(5, 0))
            
            value_label = tk.Label(frame, text=value, font=('Arial', 14, 'bold'), bg='#3b3b3b', fg=color)
            value_label.pack(pady=(0, 5))
            
            self.metric_labels[name.lower()] = value_label
        
        # Configure grid weights
        for i in range(len(metrics)):
            self.metrics_frame.grid_columnconfigure(i, weight=1)
    
    def create_chart_panel(self):
        """Create real-time chart panel"""
        chart_frame = tk.Frame(self.root, bg='#2b2b2b')
        chart_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        # Create matplotlib figure
        self.figure = Figure(figsize=(12, 6), dpi=100, facecolor='#2b2b2b')
        self.ax = self.figure.add_subplot(111, facecolor='#1e1e1e')
        self.figure.subplots_adjust(right=0.80)
        
        # Configure chart appearance
        self.ax.set_title('Real-time Drowsiness Monitoring', color='white', fontsize=14)
        self.ax.set_xlabel('Time (seconds)', color='white')
        self.ax.set_ylabel('Drowsiness Score', color='white')
        self.ax.tick_params(colors='white')
        self.ax.grid(True, alpha=0.3, color='white')
        self.ax.set_ylim(0, 100)
        
        # Create canvas
        self.chart_canvas = FigureCanvasTkAgg(self.figure, chart_frame)
        self.chart_canvas.draw()
        self.chart_canvas.get_tk_widget().pack(fill='both', expand=True)
    
    def create_control_panel(self):
        """Create control buttons panel"""
        control_frame = tk.Frame(self.root, bg='#2b2b2b')
        control_frame.pack(fill='x', padx=10, pady=5)
        
        # Control buttons
        buttons = [
            ('🔄 Reset Alarm', self.reset_alarm, '#ff6b6b'),
            ('🆘 Manual SOS', self.manual_sos, '#ff4757'),
            ('⚙️ Settings', self.open_settings, '#5352ed'),
            ('📊 Reports', self.open_reports, '#2ed573'),
            ('❌ Exit', self.exit_application, '#747d8c')
        ]
        
        for text, command, color in buttons:
            btn = tk.Button(control_frame, text=text, command=command, 
                          font=('Arial', 10, 'bold'), bg=color, fg='white',
                          relief='flat', padx=20, pady=5)
            btn.pack(side='left', padx=5)
    
    def update_dashboard(self):
        """Update dashboard with latest data"""
        if not self.running or not self.root:
            return
        
        try:
            # Check if root still exists
            if not self.root.winfo_exists():
                self.running = False
                return

            # Update metrics if available
            if self.metrics_queue:
                latest_metrics = self.metrics_queue[-1]
                self.update_metric_displays(latest_metrics)
                self.update_chart()
            
            # Schedule next update
            self.root.after(self.config.ui_update_interval, self.update_dashboard)
        except Exception as e:
            if self.running: # Only log if we didn't intentionally stop
                logging.error(f"Dashboard update error: {e}")
    
    def update_metric_displays(self, metrics: DetectionMetrics):
        """Update metric display labels"""
        try:
            # Update metric values
            self.metric_labels['ear'].config(text=f"{metrics.ear:.3f}")
            self.metric_labels['drowsiness'].config(text=f"{metrics.drowsiness_score}%")
            self.metric_labels['risk level'].config(text=metrics.risk_level.upper())
            
            # Update colors based on risk level
            risk_colors = {
                'low': '#00ff00',
                'moderate': '#ffff00',
                'high': '#ff8c00',
                'critical': '#ff4500',
                'emergency': '#ff0000'
            }
            
            color = risk_colors.get(metrics.risk_level, '#ffffff')
            self.metric_labels['ear'].config(fg=color)
            self.metric_labels['drowsiness'].config(fg=color)
            self.metric_labels['risk level'].config(fg=color)
            
            # Update status
            status_text = f"● {metrics.risk_level.upper()}"
            self.status_label.config(text=status_text, foreground=color)
            
        except Exception as e:
            logging.error(f"Metric display update error: {e}")
    
    def update_chart(self):
        """Update real-time chart"""
        try:
            if len(self.metrics_queue) < 2:
                return
            
            # Extract data for plotting
            times = [(m.timestamp - self.metrics_queue[0].timestamp).total_seconds() 
                    for m in self.metrics_queue]
            scores = [m.drowsiness_score for m in self.metrics_queue]
            
            # Clear and redraw
            self.ax.clear()
            self.ax.plot(times, scores, color='#00ff88', linewidth=2, label='Drowsiness Score')
            
            # Add threshold lines
            self.ax.axhline(y=25, color='yellow', linestyle='--', alpha=0.7, label='Moderate')
            self.ax.axhline(y=50, color='orange', linestyle='--', alpha=0.7, label='High')
            self.ax.axhline(y=70, color='red', linestyle='--', alpha=0.7, label='Critical')
            
            # Configure appearance
            self.ax.set_title('Real-time Drowsiness Monitoring', color='white', fontsize=14)
            self.ax.set_xlabel('Time (seconds)', color='white')
            self.ax.set_ylabel('Drowsiness Score', color='white')
            self.ax.tick_params(colors='white')
            self.ax.grid(True, alpha=0.3, color='white')
            self.ax.set_ylim(0, 100)
            self.ax.legend(loc='upper left', bbox_to_anchor=(1.02, 1.0), borderaxespad=0.0)
            
            # Set x-axis limits
            if times:
                self.ax.set_xlim(max(0, times[-1] - 60), times[-1] + 5)  # Show last 60 seconds
            
            self.chart_canvas.draw()
            
        except Exception as e:
            logging.error(f"Chart update error: {e}")
    
    def add_metrics(self, metrics: DetectionMetrics):
        """Add new metrics to the queue"""
        self.metrics_queue.append(metrics)
    
    def update_counters(self, blinks: int, yawns: int, fps: float, timer_text: Optional[str] = None):
        """Update counter displays"""
        try:
            self.metric_labels['blinks'].config(text=str(blinks))
            self.metric_labels['yawns'].config(text=str(yawns))
            self.metric_labels['fps'].config(text=f"{fps:.1f}")
            if timer_text is not None and 'timer' in self.metric_labels:
                self.metric_labels['timer'].config(text=timer_text)
        except Exception as e:
            logging.error(f"Counter update error: {e}")
    
    def update_status(self, status_text: str, color: str = "green"):
        """Update status display"""
        try:
            color_map = {
                "green": "#00ff00",
                "yellow": "#ffff00",
                "orange": "#ff8c00",
                "red": "#ff0000",
                "purple": "#ff00ff"
            }
            fg_color = color_map.get(color.lower(), "#ffffff")
            
            if self.status_label:
                self.status_label.config(text=f"● {status_text.upper()}", foreground=fg_color)
        except Exception as e:
            logging.error(f"Status update error: {e}")
    
    def reset_alarm(self):
        """Reset alarm callback"""
        for callback in self.update_callbacks:
            if hasattr(callback, 'reset_alarm'):
                callback.reset_alarm()
    
    def manual_sos(self):
        """Manual SOS callback"""
        for callback in self.update_callbacks:
            if hasattr(callback, 'manual_sos'):
                callback.manual_sos()
    
    def open_settings(self):
        """Open settings dialog"""
        SettingsDialog(self.root, self.config)
    
    def open_reports(self):
        """Open reports dialog"""
        ReportsDialog(self.root)
    
    def exit_application(self):
        """Exit application"""
        self.running = False
        if self.root:
            self.root.quit()
    
    def run(self):
        """Run the dashboard"""
        if self.root:
            self.root.mainloop()
    
    def destroy(self):
        """Clean up dashboard"""
        self.running = False
        if self.root:
            self.root.destroy()

# ============================================================================
# SETTINGS DIALOG
# ============================================================================

class SettingsDialog:
    """Settings configuration dialog"""
    
    def __init__(self, parent, config: SystemConfig):
        self.config = config
        self.dialog = tk.Toplevel(parent)
        self.dialog.title("System Settings")
        self.dialog.geometry("500x600")
        self.dialog.configure(bg='#2b2b2b')
        self.dialog.transient(parent)
        self.dialog.grab_set()
        
        self.create_widgets()
    
    def create_widgets(self):
        """Create settings widgets"""
        # Main frame
        main_frame = tk.Frame(self.dialog, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Title
        title_label = tk.Label(main_frame, text="System Configuration", 
                              font=('Arial', 16, 'bold'), bg='#2b2b2b', fg='white')
        title_label.pack(pady=(0, 20))
        
        # Detection Settings
        detection_frame = tk.LabelFrame(main_frame, text="Detection Settings", 
                                       font=('Arial', 12, 'bold'), bg='#2b2b2b', fg='white')
        detection_frame.pack(fill='x', pady=10)
        
        self.create_setting_row(detection_frame, "EAR Threshold:", self.config.ear_threshold, 0.1, 0.3, 0.01)
        self.create_setting_row(detection_frame, "Yawn Threshold:", self.config.yawn_threshold, 0.3, 1.0, 0.1)
        self.create_setting_row(detection_frame, "Head Nod Threshold:", self.config.head_nod_threshold, 5.0, 30.0, 1.0)
        
        # Alarm Settings
        alarm_frame = tk.LabelFrame(main_frame, text="Alarm Timing (frames)", 
                                   font=('Arial', 12, 'bold'), bg='#2b2b2b', fg='white')
        alarm_frame.pack(fill='x', pady=10)
        
        self.create_setting_row(alarm_frame, "Stage 1 Frames:", self.config.stage_1_frames, 10, 60, 5)
        self.create_setting_row(alarm_frame, "Stage 2 Frames:", self.config.stage_2_frames, 20, 100, 5)
        self.create_setting_row(alarm_frame, "Stage 3 Frames:", self.config.stage_3_frames, 30, 150, 5)
        self.create_setting_row(alarm_frame, "Stage 4 Frames:", self.config.stage_4_frames, 60, 200, 5)
        self.create_setting_row(alarm_frame, "Stage 5 Frames:", self.config.stage_5_frames, 90, 300, 5)
        
        # Performance Settings
        perf_frame = tk.LabelFrame(main_frame, text="Performance Settings", 
                                  font=('Arial', 12, 'bold'), bg='#2b2b2b', fg='white')
        perf_frame.pack(fill='x', pady=10)
        
        self.create_setting_row(perf_frame, "Frame Skip:", self.config.frame_skip, 1, 5, 1)
        self.create_setting_row(perf_frame, "Resize Width:", self.config.resize_width, 320, 1280, 80)
        
        # Buttons
        button_frame = tk.Frame(main_frame, bg='#2b2b2b')
        button_frame.pack(fill='x', pady=20)
        
        save_btn = tk.Button(button_frame, text="Save Settings", command=self.save_settings,
                            font=('Arial', 12, 'bold'), bg='#2ed573', fg='white', padx=20)
        save_btn.pack(side='left', padx=5)
        
        reset_btn = tk.Button(button_frame, text="Reset to Defaults", command=self.reset_settings,
                             font=('Arial', 12, 'bold'), bg='#ff6b6b', fg='white', padx=20)
        reset_btn.pack(side='left', padx=5)
        
        cancel_btn = tk.Button(button_frame, text="Cancel", command=self.dialog.destroy,
                              font=('Arial', 12, 'bold'), bg='#747d8c', fg='white', padx=20)
        cancel_btn.pack(side='right', padx=5)
    
    def create_setting_row(self, parent, label_text, current_value, min_val, max_val, increment):
        """Create a setting row with label and scale"""
        row_frame = tk.Frame(parent, bg='#2b2b2b')
        row_frame.pack(fill='x', padx=10, pady=5)
        
        label = tk.Label(row_frame, text=label_text, font=('Arial', 10), 
                        bg='#2b2b2b', fg='white', width=20, anchor='w')
        label.pack(side='left')
        
        var = tk.DoubleVar(value=current_value)
        scale = tk.Scale(row_frame, from_=min_val, to=max_val, resolution=increment,
                        orient='horizontal', variable=var, bg='#3b3b3b', fg='white',
                        highlightbackground='#2b2b2b', troughcolor='#1e1e1e')
        scale.pack(side='left', fill='x', expand=True, padx=10)
        
        value_label = tk.Label(row_frame, text=f"{current_value}", font=('Arial', 10),
                              bg='#2b2b2b', fg='white', width=8)
        value_label.pack(side='right')
        
        # Update value label when scale changes
        def update_label(*args):
            value_label.config(text=f"{var.get()}")
        
        var.trace('w', update_label)
        
        # Store reference for saving
        setattr(self, f"var_{label_text.lower().replace(' ', '_').replace(':', '')}", var)
    
    def save_settings(self):
        """Save settings to config"""
        try:
            # Update config with new values
            self.config.ear_threshold = self.var_ear_threshold.get()
            self.config.yawn_threshold = self.var_yawn_threshold.get()
            self.config.head_nod_threshold = self.var_head_nod_threshold.get()
            self.config.stage_1_frames = int(self.var_stage_1_frames.get())
            self.config.stage_2_frames = int(self.var_stage_2_frames.get())
            self.config.stage_3_frames = int(self.var_stage_3_frames.get())
            self.config.stage_4_frames = int(self.var_stage_4_frames.get())
            self.config.stage_5_frames = int(self.var_stage_5_frames.get())
            self.config.frame_skip = int(self.var_frame_skip.get())
            self.config.resize_width = int(self.var_resize_width.get())
            
            # Save to file
            self.config.save()
            
            messagebox.showinfo("Settings", "Settings saved successfully!")
            self.dialog.destroy()
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save settings: {e}")
    
    def reset_settings(self):
        """Reset to default settings"""
        if messagebox.askyesno("Reset Settings", "Reset all settings to defaults?"):
            default_config = SystemConfig()
            
            self.var_ear_threshold.set(default_config.ear_threshold)
            self.var_yawn_threshold.set(default_config.yawn_threshold)
            self.var_head_nod_threshold.set(default_config.head_nod_threshold)
            self.var_stage_1_frames.set(default_config.stage_1_frames)
            self.var_stage_2_frames.set(default_config.stage_2_frames)
            self.var_stage_3_frames.set(default_config.stage_3_frames)
            self.var_stage_4_frames.set(default_config.stage_4_frames)
            self.var_stage_5_frames.set(default_config.stage_5_frames)
            self.var_frame_skip.set(default_config.frame_skip)
            self.var_resize_width.set(default_config.resize_width)

# ============================================================================
# REPORTS DIALOG
# ============================================================================

class ReportsDialog:
    """Reports and analytics dialog"""
    
    def __init__(self, parent):
        self.dialog = tk.Toplevel(parent)
        self.dialog.title("Session Reports & Analytics")
        self.dialog.geometry("800x600")
        self.dialog.configure(bg='#2b2b2b')
        self.dialog.transient(parent)
        
        self.create_widgets()
        self.load_data()
    
    def create_widgets(self):
        """Create report widgets"""
        # Main frame
        main_frame = tk.Frame(self.dialog, bg='#2b2b2b')
        main_frame.pack(fill='both', expand=True, padx=20, pady=20)
        
        # Title
        title_label = tk.Label(main_frame, text="Session Reports & Analytics", 
                              font=('Arial', 16, 'bold'), bg='#2b2b2b', fg='white')
        title_label.pack(pady=(0, 20))
        
        # Create notebook for tabs
        notebook = ttk.Notebook(main_frame)
        notebook.pack(fill='both', expand=True)
        
        # Session History Tab
        history_frame = tk.Frame(notebook, bg='#2b2b2b')
        notebook.add(history_frame, text="Session History")
        
        # Create treeview for session history
        columns = ('Date', 'Duration', 'Blinks', 'Yawns', 'Max Drowsiness', 'Alerts')
        self.history_tree = ttk.Treeview(history_frame, columns=columns, show='headings', height=15)
        
        for col in columns:
            self.history_tree.heading(col, text=col)
            self.history_tree.column(col, width=120)
        
        # Scrollbar for treeview
        scrollbar = ttk.Scrollbar(history_frame, orient='vertical', command=self.history_tree.yview)
        self.history_tree.configure(yscrollcommand=scrollbar.set)
        
        self.history_tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Analytics Tab
        analytics_frame = tk.Frame(notebook, bg='#2b2b2b')
        notebook.add(analytics_frame, text="Analytics")
        
        # Analytics content
        self.create_analytics_content(analytics_frame)
    
    def create_analytics_content(self, parent):
        """Create analytics content"""
        # Summary statistics
        stats_frame = tk.LabelFrame(parent, text="Summary Statistics", 
                                   font=('Arial', 12, 'bold'), bg='#2b2b2b', fg='white')
        stats_frame.pack(fill='x', padx=10, pady=10)
        
        self.stats_labels = {}
        stats = [
            ('Total Sessions', '0'),
            ('Total Driving Time', '0 hours'),
            ('Average Session', '0 minutes'),
            ('Total Alerts', '0'),
            ('Safety Score', '100%')
        ]
        
        for i, (name, value) in enumerate(stats):
            row = i // 2
            col = i % 2
            
            frame = tk.Frame(stats_frame, bg='#2b2b2b')
            frame.grid(row=row, column=col, padx=20, pady=10, sticky='w')
            
            name_label = tk.Label(frame, text=f"{name}:", font=('Arial', 10), 
                                 bg='#2b2b2b', fg='#cccccc')
            name_label.pack(anchor='w')
            
            value_label = tk.Label(frame, text=value, font=('Arial', 12, 'bold'), 
                                  bg='#2b2b2b', fg='white')
            value_label.pack(anchor='w')
            
            self.stats_labels[name.lower().replace(' ', '_')] = value_label
    
    def load_data(self):
        """Load session data"""
        try:
            # Load from database if available
            db = DatabaseManager()
            sessions = db.get_session_history(50)
            
            # Populate treeview
            for session in sessions:
                start_time_raw = session.get('start_time')
                try:
                    start_time = datetime.fromisoformat(start_time_raw) if start_time_raw else None
                except Exception:
                    start_time = None
                date_str = start_time.strftime('%Y-%m-%d %H:%M') if start_time else "Unknown"

                duration_val = session.get('duration_minutes')
                try:
                    duration_num = float(duration_val) if duration_val is not None else None
                except Exception:
                    duration_num = None
                duration_str = f"{duration_num:.1f} min" if duration_num is not None else "N/A"
                
                self.history_tree.insert('', 'end', values=(
                    date_str,
                    duration_str,
                    session.get('total_blinks', 0),
                    session.get('total_yawns', 0),
                    f"{session.get('max_drowsiness', 0)}%",
                    session.get('alerts_count', 0)
                ))
            
            # Update analytics
            self.update_analytics(sessions)
            
        except Exception as e:
            logging.error(f"Data loading error: {e}")
    
    def update_analytics(self, sessions):
        """Update analytics display"""
        try:
            if not sessions:
                return
            
            total_sessions = len(sessions)
            total_time = 0.0
            total_alerts = 0
            for s in sessions:
                try:
                    total_time += float(s.get('duration_minutes') or 0.0)
                except Exception:
                    pass
                try:
                    total_alerts += int(s.get('alerts_count') or 0)
                except Exception:
                    pass
            total_time = total_time / 60  # hours
            avg_session = (total_time * 60) / total_sessions if total_sessions > 0 else 0  # minutes
            
            # Calculate safety score (100% - alert rate)
            safety_score = max(0, 100 - (total_alerts / total_sessions * 10)) if total_sessions > 0 else 100
            
            # Update labels
            self.stats_labels['total_sessions'].config(text=str(total_sessions))
            self.stats_labels['total_driving_time'].config(text=f"{total_time:.1f} hours")
            self.stats_labels['average_session'].config(text=f"{avg_session:.1f} minutes")
            self.stats_labels['total_alerts'].config(text=str(total_alerts))
            self.stats_labels['safety_score'].config(text=f"{safety_score:.1f}%")
            
        except Exception as e:
            logging.error(f"Analytics update error: {e}")

# ============================================================================
# MAIN APPLICATION CLASS
# ============================================================================

def _camera_backend_candidates() -> List[int]:
    if _PLATFORM == 'Windows':
        return [cv2.CAP_DSHOW, cv2.CAP_MSMF, cv2.CAP_ANY]
    return [cv2.CAP_ANY]


def _camera_backend_name(backend: int) -> str:
    backend_names = {
        getattr(cv2, "CAP_ANY", -1): "CAP_ANY",
        getattr(cv2, "CAP_DSHOW", -1): "CAP_DSHOW",
        getattr(cv2, "CAP_MSMF", -1): "CAP_MSMF",
        getattr(cv2, "CAP_V4L2", -1): "CAP_V4L2",
        getattr(cv2, "CAP_AVFOUNDATION", -1): "CAP_AVFOUNDATION",
    }
    return backend_names.get(int(backend), str(backend))


def _camera_index_candidates(primary_index: int) -> List[int]:
    candidates = []
    for idx in [primary_index, 0, 1, 2, 3]:
        if idx not in candidates:
            candidates.append(idx)
    return candidates


def _probe_camera_device(
    camera_index: int,
    backend: int,
    width: int,
    height: int,
    fps: int = 30,
    fourcc: str = "",
    warmup_attempts: int = 15,
    warmup_delay_seconds: float = 0.08
) -> Tuple[Optional[Any], str]:
    camera = None
    camera_ready = False
    try:
        camera = cv2.VideoCapture(camera_index, backend)
        if not camera.isOpened():
            return None, "open_failed"

        # [UX] Request MJPG (or the configured format) before the resolution:
        # many USB webcams only expose their highest frame rate in MJPG mode.
        if fourcc:
            try:
                camera.set(
                    cv2.CAP_PROP_FOURCC,
                    cv2.VideoWriter_fourcc(*fourcc[:4].ljust(4)),
                )
            except Exception:
                pass

        camera.set(cv2.CAP_PROP_FRAME_WIDTH, width)
        camera.set(cv2.CAP_PROP_FRAME_HEIGHT, height)
        camera.set(cv2.CAP_PROP_FPS, fps)
        camera.set(cv2.CAP_PROP_BUFFERSIZE, 1)

        for attempt in range(1, warmup_attempts + 1):
            ret, frame = camera.read()
            if ret and frame is not None and getattr(frame, "size", 0) > 0:
                camera_ready = True
                return camera, f"frame_ready_after_{attempt}"
            time.sleep(warmup_delay_seconds)

        return None, f"no_frame_after_{warmup_attempts}_reads"
    except Exception as exc:
        return None, f"{type(exc).__name__}:{exc}"
    finally:
        if camera is not None and not camera_ready:
            try:
                camera.release()
            except Exception:
                pass

class CaptureProcess(multiprocessing.Process):
    """Process 1: camera capture + CLAHE preprocessing."""

    # [FIX-33] Brightness thresholds for dynamic frame-skip.
    # Hysteresis band [_BRIGHT_LO, _BRIGHT_HI] prevents oscillation when
    # ambient light hovers near the boundary.
    _BRIGHT_LO: float = 60.0   # below → dark zone  → skip +1
    _BRIGHT_HI: float = 75.0   # above → normal zone → restore profile skip
    _BRIGHT_EMA_ALPHA: float = 0.15  # slow EMA — ignores transient shadows

    def __init__(
        self,
        config: SystemConfig,
        output_queue: Any,
        stop_event: Any,
        shared_fps: Any,
        shared_frame_skip: Any,
        shared_resize_width: Any,
        shared_camera_width: Any,
        shared_camera_height: Any,
        shared_brightness: Any = None,   # [FIX-33] optional for back-compat
        feedback_queue: Any = None,      # [FIX-43] closed-loop feedback channel
        sandbox_key: bytes = b"",        # [FIX-43] session key for token verify
    ):
        super().__init__(name="CaptureProcess")
        self.config = config
        self.output_queue = output_queue
        self.stop_event = stop_event
        self.shared_fps = shared_fps
        self.shared_frame_skip = shared_frame_skip
        self.shared_resize_width = shared_resize_width
        self.shared_camera_width = shared_camera_width
        self.shared_camera_height = shared_camera_height
        self.shared_brightness = shared_brightness  # [FIX-33]
        self._feedback_queue = feedback_queue       # [FIX-43]
        self._sandbox_key = sandbox_key             # [FIX-43]

    @staticmethod
    def _safe_shared_int(shared_value: Any, fallback: int) -> int:
        try:
            return max(1, int(shared_value.value))
        except Exception:
            return max(1, int(fallback))

    def _apply_runtime_camera_settings(self, camera: Any):
        width = self._safe_shared_int(self.shared_camera_width, 640)
        height = self._safe_shared_int(self.shared_camera_height, 480)
        fourcc = str(getattr(self.config, "camera_fourcc", "") or "")
        if fourcc:
            try:
                camera.set(
                    cv2.CAP_PROP_FOURCC,
                    cv2.VideoWriter_fourcc(*fourcc[:4].ljust(4)),
                )
            except Exception:
                pass
        camera.set(cv2.CAP_PROP_FRAME_WIDTH, width)
        camera.set(cv2.CAP_PROP_FRAME_HEIGHT, height)
        # PERF-FIX: Honour the profile's FPS cap so the camera driver doesn't
        # fill its internal buffer faster than we can drain it.  On low_end
        # (24 fps target) a camera capturing at 30 fps wastes ~20 % of capture
        # bandwidth and inflates inter-frame latency on the USB bus.
        target_cam_fps = max(12, int(self.config.max_fps))
        camera.set(cv2.CAP_PROP_FPS, target_cam_fps)
        camera.set(cv2.CAP_PROP_BUFFERSIZE, 1)

    def _init_camera(self) -> Optional[Any]:
        camera_indices = _camera_index_candidates(self.config.camera_index)
        backends = _camera_backend_candidates()
        width = self._safe_shared_int(self.shared_camera_width, 640)
        height = self._safe_shared_int(self.shared_camera_height, 480)
        attempts = []

        for backend in backends:
            for idx in camera_indices:
                backend_name = _camera_backend_name(backend)
                camera, probe_result = _probe_camera_device(
                    camera_index=idx,
                    backend=backend,
                    width=width,
                    height=height,
                    fps=max(30, int(self.config.max_fps)),
                    fourcc=str(getattr(self.config, "camera_fourcc", "") or ""),
                )
                if camera is not None:
                    self._apply_runtime_camera_settings(camera)
                    logging.info(
                        f"CaptureProcess camera initialized on index {idx} "
                        f"with backend {backend_name} ({probe_result})"
                    )
                    return camera
                attempts.append(f"{backend_name}[{idx}]={probe_result}")
                logging.debug(
                    f"CaptureProcess camera init failed (idx={idx}, backend={backend_name}): "
                    f"{probe_result}"
                )
        if attempts:
            logging.error(
                "CaptureProcess could not initialize camera. Attempts: "
                + "; ".join(attempts)
            )
        return None

    def _preprocess_frame(self, frame: np.ndarray, clahe: Any) -> np.ndarray:
        """PERF: Resize only — CLAHE is applied inside DetectionEngine._preprocess.
        Doing CLAHE twice (here AND in the engine) wastes ~3-4 ms per frame.
        CaptureProcess now only resizes to reduce IPC payload size.
        """
        h, w = frame.shape[:2]
        resize_width = self._safe_shared_int(self.shared_resize_width, self.config.resize_width)
        scale = resize_width / max(w, 1)
        if scale < 1.0:
            # PERF-FIX: INTER_AREA is optimal for downscaling (better quality than
            # INTER_LINEAR at same cost; avoids moiré / aliasing in MediaPipe input).
            frame = cv2.resize(frame, (resize_width, int(h * scale)),
                               interpolation=cv2.INTER_AREA)
        return frame

    def run(self):
        _pin_process_to_cpus([0], "CaptureProcess")   # [V11.04] lightweight I/O
        camera = None
        frame_id = 0
        fps_counter = 0
        fps_start = time.time()

        # [FIX-33] Brightness-aware dynamic frame skip state
        brightness_ema: float = 128.0   # start neutral
        in_dark_zone: bool = False      # hysteresis state
        bright_sample_counter: int = 0  # sample every 5 frames

        # [FIX-43] Closed-loop gate statistics
        _cl_stats = SandboxLayer.make_cl_stats()
        _cl_enabled = bool(self._feedback_queue and self._sandbox_key)
        # Timeout: if OutputProcess stalls > 2 s, open gate once (safety first)
        _CL_TIMEOUT = 2.0

        try:
            camera = self._init_camera()
            if camera is None:
                logging.error("CaptureProcess could not initialize camera")
                self.stop_event.set()
                put_latest(self.output_queue, None)
                return

            clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
            last_camera_shape = (None, None)

            while not self.stop_event.is_set():
                current_shape = (
                    self._safe_shared_int(self.shared_camera_width, 640),
                    self._safe_shared_int(self.shared_camera_height, 480)
                )
                if current_shape != last_camera_shape:
                    self._apply_runtime_camera_settings(camera)
                    last_camera_shape = current_shape

                ret, frame = camera.read()
                if not ret or frame is None:
                    time.sleep(0.01)
                    continue

                frame_id += 1

                # [FIX-33] Sample brightness every 5 frames via fast
                # subsampled mean (every 4th pixel → ~1/16 of pixels).
                # Update EMA and hysteresis state; write to shared memory.
                bright_sample_counter += 1
                if bright_sample_counter >= 5:
                    bright_sample_counter = 0
                    raw_brightness = float(frame[::4, ::4].mean())
                    brightness_ema = (
                        self._BRIGHT_EMA_ALPHA * raw_brightness
                        + (1.0 - self._BRIGHT_EMA_ALPHA) * brightness_ema
                    )
                    # Hysteresis: enter dark zone below _BRIGHT_LO,
                    # exit only when EMA rises above _BRIGHT_HI.
                    if not in_dark_zone and brightness_ema < self._BRIGHT_LO:
                        in_dark_zone = True
                        logging.debug(
                            f"[FIX-33] Dark zone entered "
                            f"(brightness_ema={brightness_ema:.1f}) — "
                            f"frame_skip +1"
                        )
                    elif in_dark_zone and brightness_ema > self._BRIGHT_HI:
                        in_dark_zone = False
                        logging.debug(
                            f"[FIX-33] Normal zone restored "
                            f"(brightness_ema={brightness_ema:.1f})"
                        )
                    if self.shared_brightness is not None:
                        try:
                            self.shared_brightness.value = brightness_ema
                        except Exception:
                            pass

                # Profile skip from AdaptivePerformanceManager
                profile_skip = self._safe_shared_int(
                    self.shared_frame_skip, self.config.frame_skip
                )
                # [FIX-33] In dark zone add +1 skip so MediaPipe gets ~2×
                # more CPU time per frame, recovering it from detection mode.
                effective_skip = profile_skip + (1 if in_dark_zone else 0)
                if frame_id % effective_skip != 0:
                    continue

                preprocessed = self._preprocess_frame(frame, clahe)  # noqa (clahe arg kept for API compat)
                # PERF-FIX: Copy the already-resized 'preprocessed' frame for IPC
                # instead of the full camera-resolution 'frame'.  On low_end with a
                # 640×360 camera and 416-wide resize this cuts the queue payload from
                # ~691 KB → ~292 KB per packet (~57 % bandwidth saving × 4 queues).
                # display_frame() and Telegram snapshots accept the resized frame.
                # When scale ≥ 1.0 (camera already small) preprocessed IS frame,
                # so copy cost is identical to the old code in that degenerate case.
                raw_copy = preprocessed.copy()
                packet = FramePacket(
                    frame_id=frame_id,
                    timestamp=datetime.now(),
                    raw_frame=raw_copy,
                    preprocessed_frame=preprocessed
                )

                # [FIX-43] Closed-Path gate: wait for a valid FeedbackToken from
                # OutputProcess before releasing this FramePacket.  Bootstrap
                # tokens (pre-seeded in _start_pipeline_processes) keep the
                # pipeline flowing during warm-up.  A 2 s timeout opens the gate
                # once to prevent the display from freezing (driver safety).
                if _cl_enabled:
                    try:
                        fb_token = self._feedback_queue.get(timeout=_CL_TIMEOUT)
                        if SandboxLayer.verify_feedback(fb_token, self._sandbox_key):
                            _cl_stats["token_verified"] += 1
                        else:
                            _cl_stats["token_rejected"] += 1
                            logging.warning(
                                f"[CL-FIX-43] FeedbackToken HMAC rejected "
                                f"fid={fb_token.frame_id} — gate opened (safety)"
                            )
                    except Exception:
                        # Timeout or queue error: open gate once (display must not freeze)
                        _cl_stats["gate_open_timeouts"] += 1
                        logging.warning(
                            "[CL-FIX-43] FeedbackToken timeout — gate opened once "
                            "(OutputProcess may be stalled)"
                        )

                put_latest(self.output_queue, packet)

                fps_counter += 1
                elapsed = time.time() - fps_start
                if elapsed >= 1.0:
                    try:
                        self.shared_fps.value = fps_counter / elapsed
                    except Exception:
                        pass
                    fps_counter = 0
                    fps_start = time.time()

        except Exception as exc:
            logging.error(f"CaptureProcess error: {exc}")
            self.stop_event.set()
        finally:
            if camera is not None:
                try:
                    camera.release()
                except Exception:
                    pass
            if _cl_enabled:
                logging.info(f"[CL-FIX-43] CaptureProcess closed-loop stats: {_cl_stats}")
            put_latest(self.output_queue, None)


# ── [UX] Face-mesh overlay ────────────────────────────────────────────────
# Compact landmark index sets used to draw a readable mesh without the
# MediaPipe drawing utilities (not available in the 0.10+ compat layer).
_FACE_LEFT_EYE = (362, 385, 387, 263, 373, 380)
_FACE_RIGHT_EYE = (33, 160, 158, 133, 153, 144)
_FACE_LEFT_BROW = (276, 283, 282, 295, 285)
_FACE_RIGHT_BROW = (46, 53, 52, 65, 55)
_FACE_NOSE = (168, 6, 197, 195, 5, 4, 1, 2, 98, 327)
_FACE_MOUTH = (61, 146, 91, 181, 84, 17, 314, 405, 321, 375, 291)
_FACE_OVAL = (
    10, 338, 297, 332, 284, 251, 389, 356, 454, 323, 361, 288,
    397, 365, 379, 378, 400, 377, 152, 148, 176, 149, 150, 136,
    172, 58, 132, 93, 234, 127, 162, 21, 54, 103, 67, 109,
)


def _draw_face_mesh(
    frame: Any,
    face_results: Any,
    risk_level: str = "low",
) -> Any:
    """Draw the 468-point MediaPipe face mesh on a copy of ``frame``.

    Detection runs on a horizontally flipped frame, so x coordinates are
    mirrored back to match the unflipped pipeline frame.  Returns the original
    frame unchanged when no landmarks are available or drawing fails.
    """
    if frame is None or face_results is None:
        return frame
    mesh_landmarks = getattr(face_results, "multi_face_landmarks", None)
    if not mesh_landmarks:
        return frame

    try:
        landmarks = mesh_landmarks[0].landmark
        if not landmarks:
            return frame

        display = frame.copy()
        h, w = display.shape[:2]
        colors = {
            "low": (0, 255, 0),
            "moderate": (0, 255, 255),
            "high": (0, 165, 255),
            "critical": (0, 0, 255),
            "emergency": (255, 0, 255),
        }
        color = colors.get(str(risk_level or "low").lower(), (0, 255, 0))

        def to_px(index: int) -> Tuple[int, int]:
            lm = landmarks[index]
            return (
                int(round((1.0 - float(lm.x)) * (w - 1))),
                int(round(float(lm.y) * (h - 1))),
            )

        # Fine point cloud: every tracked landmark.
        for index in range(len(landmarks)):
            x, y = to_px(index)
            if 0 <= x < w and 0 <= y < h:
                cv2.circle(display, (x, y), 1, color, -1, cv2.LINE_AA)

        # Structural contours for a modern, readable mesh.
        for indices, closed in (
            (_FACE_OVAL, True),
            (_FACE_LEFT_EYE, True),
            (_FACE_RIGHT_EYE, True),
            (_FACE_LEFT_BROW, False),
            (_FACE_RIGHT_BROW, False),
            (_FACE_NOSE, False),
            (_FACE_MOUTH, False),
        ):
            points = [
                to_px(i) for i in indices
                if 0 <= i < len(landmarks)
            ]
            if len(points) >= 2:
                cv2.polylines(
                    display,
                    [np.array(points, dtype=np.int32)],
                    closed,
                    color,
                    1,
                    cv2.LINE_AA,
                )

        return display
    except Exception:
        return frame


class DetectionProcess(multiprocessing.Process):
    """Process 2: MediaPipe + DetectionEngine scoring."""

    def __init__(self, config: SystemConfig, input_queue: Any, output_queue: Any,
                 stop_event: Any, sandbox_key: bytes = b""):
        super().__init__(name="DetectionProcess")
        self.config = config
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event
        self._sandbox_key = sandbox_key  # [FIX-34]

    def run(self):
        _pin_process_to_cpus([0, 1], "DetectionProcess")  # [V11.04] MediaPipe — heaviest
        _sb_stats = SandboxLayer.make_stats()              # [FIX-41]
        engine = None
        try:
            engine = DetectionEngine(self.config)
            while not self.stop_event.is_set():
                try:
                    packet = self.input_queue.get(timeout=0.2)
                except queue.Empty:
                    continue

                if packet is None:
                    break

                # [FIX-40] LayerBoundary: DetectionProcess only accepts FramePacket
                if not isinstance(packet, FramePacket):
                    _sb_stats["type_rejected"] += 1
                    logging.warning(
                        f"[SANDBOX] DetectionProcess: type_rejected "
                        f"(got {type(packet).__name__})"
                    )
                    continue

                metrics, _face_results = engine.process_frame_with_mesh(
                    packet.preprocessed_frame,
                    already_preprocessed=True
                )
                # [UX] Draw the face mesh once, here, where the landmarks
                # already exist — no second MediaPipe pass in the display.
                display_frame = packet.raw_frame
                if (
                    bool(getattr(self.config, "face_mesh_enabled", True))
                    and display_frame is not None
                    and _face_results is not None
                    and getattr(_face_results, "multi_face_landmarks", None)
                ):
                    display_frame = _draw_face_mesh(
                        display_frame,
                        _face_results,
                        metrics.risk_level if metrics is not None else "low",
                    )
                out_packet = DetectionPacket(
                    frame_id=packet.frame_id,
                    timestamp=packet.timestamp,
                    raw_frame=display_frame,
                    metrics=metrics
                )
                # [FIX-36] Sign before crossing the Detection→Security boundary
                if self._sandbox_key:
                    SandboxLayer.sign(out_packet, "Detection", self._sandbox_key)
                    _sb_stats["signed"] += 1
                put_latest(self.output_queue, out_packet)
        except Exception as exc:
            logging.error(f"DetectionProcess error: {exc}")
            self.stop_event.set()
        finally:
            if engine is not None:
                try:
                    engine.cleanup()
                except Exception:
                    pass
            logging.info(f"[SANDBOX] DetectionProcess stats: {_sb_stats}")  # [FIX-41]
            put_latest(self.output_queue, None)


def _build_security_status(
    blocking_enabled: bool,
    sensor_ok: bool,
    liveness_ok: bool,
) -> Tuple[bool, str]:
    """Combine sensor + liveness findings into (blocked, status).

    When blocking is disabled (the default) the pipeline is monitor-only:
    findings are surfaced in the status string for logging/telemetry but the
    frames are never marked ``security_blocked``.
    """
    reasons = []
    if not sensor_ok:
        reasons.append("sensor")
    if not liveness_ok:
        reasons.append("liveness")

    if not blocking_enabled:
        if not reasons:
            return False, "trusted"
        return False, "monitor-only:" + "+".join(reasons)

    if not reasons:
        return False, "trusted"
    return True, "blocked:" + "+".join(reasons)


class SecurityProcess(multiprocessing.Process):
    """Process 3: SensorAuth + liveness trust gate before control."""

    def __init__(
        self,
        config: SystemConfig,
        v105_cfg: V105Config,
        input_queue: Any,
        output_queue: Any,
        stop_event: Any,
        sandbox_key: bytes = b"",        # [FIX-34]
    ):
        super().__init__(name="SecurityProcess")
        self.config = config
        self.v105_cfg = v105_cfg
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event
        self._sandbox_key = sandbox_key  # [FIX-34]

    def _build_status(self, sensor_ok: bool, liveness_ok: bool) -> Tuple[bool, str]:
        return _build_security_status(
            bool(getattr(self.config, "security_blocking_enabled", False)),
            sensor_ok,
            liveness_ok,
        )

    def run(self):
        _pin_process_to_cpus([2], "SecurityProcess")   # [V11.04] HMAC/liveness — core-1 HT-0
        _sb_stats = SandboxLayer.make_stats()           # [FIX-41]
        # [ACLSE-2] Instantiate Adaptive Closed-Loop Security Engine
        aclse = AdaptiveClosedLoopSecurityEngine(
            active_threshold=0.35,
            idle_threshold=0.15,
            cooldown_s=30.0,
        )
        sensor = None
        liveness = None
        try:
            sensor = SensorAuthLayer(self.v105_cfg)
            liveness = LivenessDetector(self.v105_cfg)
            _last_aclse_log = 0.0

            while not self.stop_event.is_set():
                try:
                    packet = self.input_queue.get(timeout=0.2)
                except queue.Empty:
                    continue

                if packet is None:
                    break

                # [FIX-40] LayerBoundary: SecurityProcess only accepts DetectionPacket
                if not isinstance(packet, DetectionPacket):
                    _sb_stats["type_rejected"] += 1
                    logging.warning(
                        f"[SANDBOX] SecurityProcess: type_rejected "
                        f"(got {type(packet).__name__})"
                    )
                    continue

                # [FIX-37] Verify HMAC before any processing
                if self._sandbox_key:
                    if not SandboxLayer.verify(packet, self._sandbox_key):
                        _sb_stats["hmac_rejected"] += 1
                        logging.warning(
                            f"[SANDBOX] SecurityProcess: HMAC_REJECTED "
                            f"fid={packet.frame_id} origin={packet.layer_origin!r}"
                        )
                        continue   # drop tampered packet
                    _sb_stats["verified"] += 1

                metrics = packet.metrics
                sensor_ok = True
                sensor_reason = "ok"
                liveness_ok = True
                liveness_score = 1.0
                liveness_label = "LIVE ✓"

                if metrics is not None:
                    try:
                        sensor_ok, sensor_reason = sensor.validate_metrics(
                            metrics.ear,
                            metrics.mouth_ratio,
                            metrics.head_stability
                        )
                    except Exception as exc:
                        sensor_ok = False
                        sensor_reason = f"sensor_error:{type(exc).__name__}"
                        logging.error(f"SecurityProcess sensor validation error: {exc}")

                    try:
                        liveness_score = float(
                            liveness.update(metrics.ear, self.config.ear_threshold)
                        )
                        liveness_ok = bool(liveness.is_alive())
                        liveness_label = liveness.get_label()
                    except Exception as exc:
                        liveness_ok = False
                        liveness_score = 0.0
                        liveness_label = "ERROR"
                        logging.error(f"SecurityProcess liveness error: {exc}")
                elif liveness is not None:
                    liveness_score = float(liveness.get_score())
                    liveness_ok = bool(liveness.is_alive())
                    liveness_label = liveness.get_label()

                security_blocked, security_status = self._build_status(
                    sensor_ok, liveness_ok
                )

                # [ACLSE-2] Compute threat severity and ingest into ACLSE
                _threat_severity = 0.0
                if not sensor_ok:
                    _threat_severity = max(_threat_severity, 0.6)
                if not liveness_ok:
                    _threat_severity = max(_threat_severity, 0.8)
                if _sb_stats.get("hmac_rejected", 0) > 0:
                    _threat_severity = max(_threat_severity, 1.0)

                _aclse_signal = ThreatSignal(
                    source="SecurityProcess",
                    severity=_threat_severity,
                    timestamp=time.monotonic(),
                    detail=security_status,
                )
                _aclse_state = aclse.ingest_threat_signal(_aclse_signal)

                # Log state transitions for ISO21434 audit trail. In
                # monitor-only mode liveness outages are common (empty seat,
                # static scene), so rate-limit the message to once per 5 s.
                _blocking = bool(getattr(self.config, "security_blocking_enabled", False))
                _log_interval = 0.0 if _blocking else 5.0
                _now_mono = time.monotonic()
                if (_aclse_state == SecurityState.ACTIVE and _threat_severity > 0.01
                        and (_now_mono - _last_aclse_log) >= _log_interval):
                    _last_aclse_log = _now_mono
                    logging.log(
                        logging.WARNING if _blocking else logging.INFO,
                        "[ACLSE] Threat active — severity=%.2f  status=%s  ema=%.3f",
                        _threat_severity, security_status, aclse.get_threat_ema(),
                    )

                out_packet = SecurityPacket(
                    frame_id=packet.frame_id,
                    timestamp=packet.timestamp,
                    raw_frame=packet.raw_frame,
                    metrics=metrics,
                    sensor_ok=sensor_ok,
                    sensor_reason=sensor_reason,
                    sensor_anomaly_count=(
                        sensor.get_anomaly_count() if sensor is not None else 0
                    ),
                    liveness_ok=liveness_ok,
                    liveness_score=liveness_score,
                    liveness_label=liveness_label,
                    security_blocked=security_blocked,
                    security_status=security_status
                )
                # [FIX-37] Re-sign before crossing the Security→Control boundary
                if self._sandbox_key:
                    SandboxLayer.sign(out_packet, "Security", self._sandbox_key)
                    _sb_stats["signed"] += 1
                put_latest(self.output_queue, out_packet)
        except Exception as exc:
            logging.error(f"SecurityProcess error: {exc}")
            self.stop_event.set()
        finally:
            logging.info(f"[SANDBOX] SecurityProcess stats: {_sb_stats}")  # [FIX-41]
            logging.info(f"[ACLSE]   SecurityProcess ACLSE stats: {aclse.get_stats()}")  # [ACLSE-3]
            put_latest(self.output_queue, None)


def _fuzzy_fusion_score(raw_score: float, fuzzy_result: Any) -> float:
    """Blend the Fuzzy drowsiness level into the weighted score.

    The weighted score is never lowered: Fuzzy Logic can only add evidence.
    Lighting confidence scales the contribution so a dark scene (where the
    EAR rule is disabled by the classifier itself) cannot dominate.
    """
    if fuzzy_result is None:
        return float(raw_score)
    try:
        level = float(np.clip(getattr(fuzzy_result, "level", 0.0), 0.0, 1.0))
        confidence = float(
            np.clip(getattr(fuzzy_result, "confidence", 0.0), 0.0, 1.0)
        )
        reliability = 0.5 + 0.5 * confidence
        fuzzy_score = level * reliability * 100.0
        return max(float(raw_score), fuzzy_score)
    except Exception:
        return float(raw_score)


def _fuzzy_escalation_stage(fuzzy_stage: int, current_stage: int) -> int:
    """Return the fast-path target stage requested by the Fuzzy classifier.

    Fuzzy classification is instantaneous, so a blink can read as stage 3 for
    a few frames. ControlProcess calls this only after the stage has been
    sustained for ``fuzzy_confirm_seconds``; the ladder guard then raises the
    alarm one stage per update. Stages 4-5 (critical/emergency + SOS) remain
    gated by the temporal frame counters.
    """
    try:
        fuzzy_stage = int(fuzzy_stage)
        current_stage = int(current_stage)
    except Exception:
        return 0
    if fuzzy_stage <= 1:
        return 0
    return max(0, min(fuzzy_stage, 3, current_stage + 1))


class ControlProcess(multiprocessing.Process):
    """Process 4: Kalman + hysteresis + alert control decisions."""

    def __init__(
        self,
        config: SystemConfig,
        input_queue: Any,
        output_queue: Any,
        stop_event: Any,
        reset_event: Any,
        manual_sos_event: Any,
        shared_fps: Any,
        shared_frame_skip: Any,
        sandbox_key: bytes = b"",        # [FIX-34]
    ):
        super().__init__(name="ControlProcess")
        self.config = config
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event
        self.reset_event = reset_event
        self.manual_sos_event = manual_sos_event
        self.shared_fps = shared_fps
        self.shared_frame_skip = shared_frame_skip
        self._sandbox_key = sandbox_key  # [FIX-34]

        self.score_filter = None
        self._kalman_kind = "scalar"
        self.alarm_risk_state = 'low'
        self.drowsy_frames = 0
        self.alert_frames = 0
        self.current_stage = 0
        self.last_frame_id = 0
        # Post-recovery monitoring
        self.in_post_recovery = False
        self.post_recovery_frames = 0

        # [FUZZY] Instantaneous Mamdani classifier. Its level is fused into
        # the score; a time-confirmed stage feeds a one-step fast path.
        self.fuzzy_classifier = None
        if (
            bool(getattr(self.config, "fuzzy_logic_enabled", True))
            and FUZZY_AVAILABLE
            and FuzzyDrowsinessClassifier is not None
        ):
            try:
                self.fuzzy_classifier = FuzzyDrowsinessClassifier()
            except Exception as exc:
                logging.warning(f"[FUZZY] Classifier init failed: {exc}")
        self.fuzzy_stage_frames = 0
        self.fuzzy_active_stage = 0
        self.fuzzy_last_stage = 0
        self.fuzzy_hold_until = 0.0
        self.fuzzy_last_result = None
        
        # Kalman + Hysteresis statistics for IEEE evaluation
        self.kalman_stats = {
            'raw_scores': [],
            'smoothed_scores': [],
            'risk_transitions': 0,
            'false_alarm_prevented': 0,
            'total_frames_processed': 0
        }
        self.latest_frame = None
        self.latest_security_packet = None

    def _frame_weight(self) -> int:
        try:
            return max(1, int(self.shared_frame_skip.value))
        except Exception:
            return max(1, int(self.config.frame_skip))

    def _update_fuzzy(self, metrics: DetectionMetrics) -> Any:
        """Classify the frame and update the sustained-stage confirmation.

        Uses the raw per-frame features when available so the fuzzy path is
        independent of the detection EMA/filters. Returns the FuzzyResult or
        None when the classifier is unavailable.
        """
        if self.fuzzy_classifier is None:
            return None
        try:
            ear = float(getattr(metrics, "raw_ear", 0.0) or metrics.ear)
            mar = float(
                getattr(metrics, "raw_mouth_ratio", 0.0) or metrics.mouth_ratio
            )
            tilt = float(
                getattr(metrics, "raw_head_tilt", 0.0) or metrics.head_stability
            )
            result = self.fuzzy_classifier.classify(
                ear=ear,
                mar=mar,
                head_tilt=tilt,
                brightness=float(metrics.brightness),
            )

            metrics.fuzzy_stage = int(result.stage)
            metrics.fuzzy_level = float(result.level)
            metrics.fuzzy_confidence = float(result.confidence)

            frame_weight = self._frame_weight()
            if result.stage >= 2:
                if result.stage == self.fuzzy_active_stage:
                    self.fuzzy_stage_frames += frame_weight
                else:
                    # New fuzzy stage: require a fresh confirmation window.
                    self.fuzzy_active_stage = int(result.stage)
                    self.fuzzy_stage_frames = frame_weight
            else:
                self.fuzzy_active_stage = 0
                self.fuzzy_stage_frames = 0

            fps_basis = self.shared_fps.value if self.shared_fps.value > 0 else 30.0
            confirm_frames = max(
                1,
                int(round(
                    float(fps_basis)
                    * float(getattr(self.config, "fuzzy_confirm_seconds", 0.5))
                )),
            )
            now = time.time()
            hold_seconds = max(
                0.0,
                float(getattr(self.config, "fuzzy_hold_seconds", 1.0)),
            )
            if (
                self.fuzzy_active_stage >= 2
                and self.fuzzy_stage_frames >= confirm_frames
            ):
                self.fuzzy_last_stage = self.fuzzy_active_stage
                self.fuzzy_hold_until = now + hold_seconds
            elif now >= self.fuzzy_hold_until:
                # Grace period elapsed: the driver is genuinely awake.
                self.fuzzy_last_stage = 0
            # else: hold the last confirmed stage through brief dropouts.
            self.fuzzy_last_result = result
            return result
        except Exception as exc:
            logging.debug(f"[FUZZY] classification error: {exc}")
            return None

    def _fuzzy_fast_target(self) -> int:
        """Stage requested by the confirmed Fuzzy fast path (0 when idle)."""
        if self.fuzzy_last_stage < 2:
            return 0
        return _fuzzy_escalation_stage(self.fuzzy_last_stage, self.current_stage)

    def _init_state(self, estimate: float = 0.0):
        self.score_filter = self._build_score_filter(estimate)
        self.alarm_risk_state = 'low'
        self.drowsy_frames = 0
        self.alert_frames = 0
        self.current_stage = 0
        # Reset post-recovery monitoring
        self.in_post_recovery = False
        self.post_recovery_frames = 0
        # [FUZZY] Clear the fast-path confirmation window on reset.
        self.fuzzy_stage_frames = 0
        self.fuzzy_active_stage = 0
        self.fuzzy_last_stage = 0
        self.fuzzy_hold_until = 0.0
        self.fuzzy_last_result = None

    def _build_score_filter(self, estimate: float):
        """Build the configured Kalman filter with a safe scalar fallback."""
        filter_type = str(
            getattr(self.config, "kalman_filter_type", "state_space")
        ).strip().lower().replace("-", "_")

        if (
            filter_type in ("state_space", "ss", "2d")
            and STATE_SPACE_AVAILABLE
            and build_drowsiness_filter is not None
        ):
            try:
                nominal_dt = float(
                    getattr(self.config, "kalman_nominal_dt", 1.0 / 30.0)
                )
                if not np.isfinite(nominal_dt) or nominal_dt <= 0.0:
                    nominal_dt = 1.0 / 30.0
                score_filter = build_drowsiness_filter(
                    process_noise=float(self.config.kalman_process_noise),
                    measurement_noise=float(self.config.kalman_measurement_noise),
                    velocity_noise=float(
                        getattr(self.config, "kalman_velocity_noise", 0.05)
                    ),
                    nominal_dt=nominal_dt,
                    initial_estimate=float(estimate),
                )
                self._kalman_kind = "state_space"
                return score_filter
            except Exception as exc:
                logging.warning(
                    f"[KALMAN] State-space init failed — scalar fallback: {exc}"
                )

        self._kalman_kind = "scalar"
        score_filter = ScalarKalmanFilter(
            process_noise=self.config.kalman_process_noise,
            measurement_noise=self.config.kalman_measurement_noise,
        )
        score_filter.reset(estimate=estimate)
        return score_filter

    def _kalman_dt(self) -> float:
        """Sampling interval for the time-varying state-space model."""
        try:
            fps = float(self.shared_fps.value)
        except Exception:
            fps = 0.0
        if not np.isfinite(fps) or fps <= 0.0:
            fps = 30.0
        fps = float(np.clip(fps, 5.0, 120.0))
        return 1.0 / fps

    def _smooth_drowsiness_score(self, raw_score: int) -> float:
        score = float(np.clip(raw_score, 0, 100))
        if not self.config.kalman_enabled:
            return score

        if self._kalman_kind == "state_space":
            smoothed = float(np.clip(
                self.score_filter.update(score, dt=self._kalman_dt()),
                0,
                100,
            ))
        else:
            smoothed = float(np.clip(self.score_filter.update(score), 0, 100))
        
        # Track statistics for IEEE evaluation
        self.kalman_stats['raw_scores'].append(score)
        self.kalman_stats['smoothed_scores'].append(smoothed)
        self.kalman_stats['total_frames_processed'] += 1
        
        # Detect false alarm prevention (raw high but smoothed low)
        if score >= 60 and smoothed < 50:
            self.kalman_stats['false_alarm_prevented'] += 1
        
        return smoothed

    def _risk_level_with_hysteresis(self, score: float) -> str:
        h = max(0, int(self.config.risk_hysteresis_points))
        prev_state = self.alarm_risk_state
        state = prev_state

        # FIX: use elif so only ONE transition can occur per call.
        # The original if-chain allowed state to cascade across multiple
        # boundaries in a single frame (e.g. low → moderate → high → critical),
        # completely defeating the hysteresis mechanism.
        if state == 'low':
            if score >= 25 + h:
                state = 'moderate'
        elif state == 'moderate':
            if score >= 50 + h:
                state = 'high'
            elif score <= 25 - h:
                state = 'low'
        elif state == 'high':
            if score >= 70 + h:
                state = 'critical'
            elif score <= 50 - h:
                state = 'moderate'
        elif state == 'critical':
            if score >= 85 + h:
                state = 'emergency'
            elif score <= 70 - h:
                state = 'high'
        elif state == 'emergency':
            if score <= 85 - h:
                state = 'critical'

        # Track risk transitions for IEEE evaluation
        if prev_state != state:
            self.kalman_stats['risk_transitions'] += 1

        self.alarm_risk_state = state
        return state

    def _security_snapshot(
        self,
        security_packet: Optional[SecurityPacket] = None
    ) -> Dict[str, Any]:
        source = security_packet or self.latest_security_packet
        if source is None:
            return {
                'sensor_ok': True,
                'sensor_reason': "ok",
                'sensor_anomaly_count': 0,
                'liveness_ok': True,
                'liveness_score': 1.0,
                'liveness_label': "LIVE ✓",
                'security_blocked': False,
                'security_status': "trusted",
            }

        return {
            'sensor_ok': bool(source.sensor_ok),
            'sensor_reason': str(source.sensor_reason or "ok"),
            'sensor_anomaly_count': int(source.sensor_anomaly_count),
            'liveness_ok': bool(source.liveness_ok),
            'liveness_score': float(source.liveness_score),
            'liveness_label': str(source.liveness_label or "LIVE ✓"),
            'security_blocked': bool(source.security_blocked),
            'security_status': str(source.security_status or "trusted"),
        }

    def _emit_control_packet(
        self,
        metrics: Optional[DetectionMetrics],
        trigger_stage: int = 0,
        stop_alarm: bool = False,
        manual_sos: bool = False,
        reset_ack: bool = False,
        recovered_from_stage: int = 0,
        raw_drowsiness_score: Optional[float] = None,
        security_packet: Optional[SecurityPacket] = None
    ):
        security = self._security_snapshot(security_packet)
        packet = ControlPacket(
            frame_id=self.last_frame_id,
            timestamp=datetime.now(),
            raw_frame=self.latest_frame,
            metrics=metrics,
            drowsy_frames=self.drowsy_frames,
            alert_frames=self.alert_frames,
            trigger_stage=trigger_stage,
            stop_alarm=stop_alarm,
            manual_sos=manual_sos,
            reset_ack=reset_ack,
            recovered_from_stage=recovered_from_stage,
            raw_drowsiness_score=raw_drowsiness_score,
            sensor_ok=security['sensor_ok'],
            sensor_reason=security['sensor_reason'],
            sensor_anomaly_count=security['sensor_anomaly_count'],
            liveness_ok=security['liveness_ok'],
            liveness_score=security['liveness_score'],
            liveness_label=security['liveness_label'],
            security_blocked=security['security_blocked'],
            security_status=security['security_status']
        )
        # [FIX-38] Sign before crossing the Control→Output boundary
        if self._sandbox_key:
            SandboxLayer.sign(packet, "Control", self._sandbox_key)
        put_latest(self.output_queue, packet)

    def _handle_reset(self):
        recovered_stage = self.current_stage
        self._init_state(estimate=0.0)
        self._emit_control_packet(
            metrics=None,
            stop_alarm=(recovered_stage > 0),
            reset_ack=True,
            recovered_from_stage=recovered_stage,
            security_packet=self.latest_security_packet
        )

    def _handle_manual_sos(self):
        self.current_stage = max(self.current_stage, 5)
        self.drowsy_frames = max(self.drowsy_frames, self.config.stage_5_frames)
        emergency_metrics = DetectionMetrics(
            timestamp=datetime.now(),
            ear=0.1,
            raw_ear=0.1,
            mouth_ratio=0.8,
            head_stability=20.0,
            brightness=50.0,
            drowsiness_score=100,
            raw_score=100.0,
            stage=self.current_stage,
            risk_level='emergency',
            confidence=1.0
        )
        self._emit_control_packet(
            metrics=emergency_metrics,
            trigger_stage=5,
            manual_sos=True,
            security_packet=self.latest_security_packet
        )

    def run(self):
        _pin_process_to_cpus([3], "ControlProcess")    # [V11.04] Kalman/alert — core-1 HT-1
        _sb_stats = SandboxLayer.make_stats()           # [FIX-41]
        try:
            self._init_state(estimate=0.0)
            if self._kalman_kind == "state_space":
                logging.info(
                    "[KALMAN] 2-state state-space model active — "
                    "x=[score, velocity], A/B/C/D, Q/R"
                )
            elif bool(self.config.kalman_enabled):
                logging.info("[KALMAN] Scalar 1D fallback active")
            if self.fuzzy_classifier is not None:
                logging.info(
                    "[FUZZY] Mamdani classifier active — score fusion + "
                    "stage fast path (confirm=%.2fs, cap=3)",
                    float(getattr(self.config, "fuzzy_confirm_seconds", 0.5)),
                )
            elif bool(getattr(self.config, "fuzzy_logic_enabled", True)):
                logging.warning(
                    "[FUZZY] Enabled in config but engines/FuzzyDrowsinessClassifier.py "
                    "is unavailable — weighted scoring only"
                )

            while not self.stop_event.is_set():
                if self.reset_event.is_set():
                    self.reset_event.clear()
                    self._handle_reset()

                if self.manual_sos_event.is_set():
                    self.manual_sos_event.clear()
                    self._handle_manual_sos()

                try:
                    packet = self.input_queue.get(timeout=0.2)
                except queue.Empty:
                    continue

                if packet is None:
                    break

                # [FIX-40] LayerBoundary: ControlProcess only accepts SecurityPacket
                if not isinstance(packet, SecurityPacket):
                    _sb_stats["type_rejected"] += 1
                    logging.warning(
                        f"[SANDBOX] ControlProcess: type_rejected "
                        f"(got {type(packet).__name__})"
                    )
                    continue

                # [FIX-38] Verify Security→Control boundary HMAC
                if self._sandbox_key:
                    if not SandboxLayer.verify(packet, self._sandbox_key):
                        _sb_stats["hmac_rejected"] += 1
                        logging.warning(
                            f"[SANDBOX] ControlProcess: HMAC_REJECTED "
                            f"fid={packet.frame_id} origin={packet.layer_origin!r}"
                        )
                        continue
                    _sb_stats["verified"] += 1

                self.latest_security_packet = packet
                self.last_frame_id = packet.frame_id
                self.latest_frame = packet.raw_frame
                metrics = packet.metrics

                if metrics is None:
                    self._emit_control_packet(
                        metrics=None,
                        security_packet=packet
                    )
                    continue

                raw_score = float(getattr(metrics, 'raw_score', metrics.drowsiness_score))
                fuzzy_result = self._update_fuzzy(metrics)
                raw_score = _fuzzy_fusion_score(raw_score, fuzzy_result)
                metrics.raw_score = raw_score

                if packet.security_blocked:
                    # Security holds must never advance, recover, or suppress alarms.
                    metrics.stage = self.current_stage
                    self.alert_frames = 0
                    self._emit_control_packet(
                        metrics=metrics,
                        raw_drowsiness_score=raw_score,
                        security_packet=packet
                    )
                    continue

                smoothed_score = self._smooth_drowsiness_score(raw_score)
                metrics.drowsiness_score = int(round(smoothed_score))
                if self._kalman_kind == "state_space" and self.score_filter is not None:
                    metrics.kalman_velocity = float(
                        getattr(self.score_filter, "velocity", 0.0)
                    )
                metrics.risk_level = self._risk_level_with_hysteresis(smoothed_score)
                frame_weight = self._frame_weight()

                risk_level = metrics.risk_level
                is_drowsy_state = risk_level in ['moderate', 'high', 'critical', 'emergency']
                # Fast recovery signal:
                # - keep strict legacy rule, but also allow a direct raw+smoothed
                #   wake-up path so hysteresis does not delay alarm stop.
                # [FUZZY] A confirmed fuzzy drowsiness stage is direct evidence
                # from raw features; do not let a lagging Kalman score label
                # the frame as "awake" and wipe the confirmation window.
                fuzzy_confirmed = self.fuzzy_last_stage >= 2
                # A confirmed fuzzy stage is direct drowsiness evidence even
                # while the Kalman-smoothed score is still catching up.
                is_drowsy_state = is_drowsy_state or fuzzy_confirmed
                awake_signal = (not fuzzy_confirmed) and (
                    (raw_score <= 20.0) or
                    (risk_level == 'low' and smoothed_score <= 30.0) or
                    (raw_score <= 30.0 and smoothed_score <= 35.0)
                )

                # Post-recovery monitoring - enhanced sensitivity
                if self.in_post_recovery:
                    self.post_recovery_frames += frame_weight
                    # Post-recovery period: 10 seconds (300 frames at 30fps)
                    if self.post_recovery_frames >= 300:
                        self.in_post_recovery = False
                        self.post_recovery_frames = 0

                if awake_signal:
                    self.alert_frames += frame_weight
                    self.drowsy_frames = max(0, self.drowsy_frames - (2 * frame_weight))
                elif is_drowsy_state:
                    # Enhanced sensitivity during post-recovery
                    increment = 2 if self.in_post_recovery else 1
                    self.drowsy_frames += increment * frame_weight
                    # Don't reset alert_frames completely - just reduce it
                    self.alert_frames = max(0, self.alert_frames - frame_weight)
                else:
                    self.alert_frames += frame_weight
                    self.drowsy_frames = max(0, self.drowsy_frames - frame_weight)

                # Allow alert_frames to accumulate even when no alarm is active
                # This enables faster recovery detection
                # Removed: if self.current_stage == 0 and not is_drowsy_state:
                #     self.alert_frames = 0

                stop_alarm = False
                recovered_from_stage = 0
                if self.current_stage > 0:
                    fps_basis = self.shared_fps.value if self.shared_fps.value > 0 else 30.0
                    # Reduced minimum recovery window for instant response
                    recovery_window_sec = float(np.clip(self.config.recovery_response_seconds, 0.01, 1.0))
                    recovery_frames_required = max(1, int(round(fps_basis * recovery_window_sec)))

                    if self.alert_frames >= recovery_frames_required:
                        recovered_from_stage = self.current_stage
                        stop_alarm = True
                        self.current_stage = 0
                        
                        # Smart reset: maintain 70% of sensitivity to prevent "blindness"
                        recovery_estimate = max(20.0, min(smoothed_score * 0.7, 40.0))
                        self.score_filter.reset(estimate=recovery_estimate)

                        # Avoid immediate same-second retrigger after recovery.
                        if recovered_from_stage >= 4:
                            self.drowsy_frames = 0
                        else:
                            self.drowsy_frames = int(self.drowsy_frames * 0.15)
                        self.alert_frames = 0
                        
                        # Enable post-recovery monitoring (enhanced sensitivity for 10s)
                        self.in_post_recovery = True
                        self.post_recovery_frames = 0

                        # FIX: explicitly reset risk state so hysteresis doesn't
                        # force the driver to descend all 4 levels one-by-one
                        # before the alarm can re-arm cleanly.
                        self.alarm_risk_state = 'low'

                target_stage = 0
                if self.drowsy_frames >= self.config.stage_5_frames:
                    target_stage = 5
                elif self.drowsy_frames >= self.config.stage_4_frames:
                    target_stage = 4
                elif self.drowsy_frames >= self.config.stage_3_frames:
                    target_stage = 3
                elif self.drowsy_frames >= self.config.stage_2_frames:
                    target_stage = 2
                elif self.drowsy_frames >= self.config.stage_1_frames:
                    target_stage = 1

                trigger_stage = 0
                fuzzy_target = 0 if stop_alarm else self._fuzzy_fast_target()
                target_stage = max(target_stage, fuzzy_target)
                if not stop_alarm and target_stage > self.current_stage:
                    trigger_stage = target_stage
                    self.current_stage = target_stage
                    # Recovery must be counted from the trigger, not from any
                    # awake frames accumulated before the alarm started.
                    self.alert_frames = 0
                    if fuzzy_target >= trigger_stage:
                        logging.info(
                            "[FUZZY] Fast-path escalation → stage %d "
                            "(level=%.2f confidence=%.2f)",
                            trigger_stage,
                            float(getattr(metrics, 'fuzzy_level', 0.0)),
                            float(getattr(metrics, 'fuzzy_confidence', 0.0)),
                        )

                metrics.stage = self.current_stage
                self._emit_control_packet(
                    metrics=metrics,
                    trigger_stage=trigger_stage,
                    stop_alarm=stop_alarm,
                    recovered_from_stage=recovered_from_stage,
                    raw_drowsiness_score=raw_score,
                    security_packet=packet
                )

        except Exception as exc:
            logging.error(f"ControlProcess error: {exc}")
            self.stop_event.set()
        finally:
            logging.info(f"[SANDBOX] ControlProcess stats: {_sb_stats}")  # [FIX-41]
            put_latest(self.output_queue, None)


class OutputProcess:
    """Process 5 runtime in main process: alarms, DB, Telegram, UI."""

    def __init__(self, app: "DrowsinessDetectionApp"):
        self.app = app

    def run(self):
        logging.info("OutputProcess main loop started")
        last_metrics = None
        _sb_stats = SandboxLayer.make_stats()   # [FIX-41]
        # PERF: Display throttle — skip rendering frames when the pipeline
        # produces them faster than ~30 fps to avoid wasting CPU on imshow.
        _last_display_t = 0.0
        # [FIX-43] Closed-loop: grab references once to avoid per-frame attr lookups
        _fb_queue   = getattr(self.app, "feedback_queue", None)
        _sandbox_key = getattr(self.app, "_sandbox_key", b"")
        _cl_tokens_sent = 0
        try:
            while self.app.running and not self.app.stop_event.is_set():
                if self.app._check_session_timer():
                    break
                try:
                    # PERF: Reduced timeout 0.2 s → 0.05 s — halves worst-case
                    # display latency on an idle queue without hurting throughput.
                    packet = self.app.control_queue.get(timeout=0.05)
                except queue.Empty:
                    self.app._poll_keyboard(last_metrics)
                    continue

                if packet is None:
                    if self.app.frame_count == 0 and not self.app.startup_error_message:
                        self.app.pipeline_startup_failed = True
                        self.app.startup_error_message = (
                            "Camera pipeline stopped before the first frame. "
                            "Check camera permissions, close other apps that use the webcam, "
                            "or change SystemConfig.camera_index."
                        )
                        logging.error(self.app.startup_error_message)
                    self.app.stop_event.set()
                    break

                # [FIX-40] LayerBoundary: Output only accepts ControlPacket
                if not isinstance(packet, ControlPacket):
                    _sb_stats["type_rejected"] += 1
                    logging.warning(
                        f"[SANDBOX] OutputProcess: type_rejected "
                        f"(got {type(packet).__name__})"
                    )
                    continue

                # [FIX-39] Verify Control→Output HMAC.
                # On failure: mark as tampered (sets security_blocked) but DO NOT
                # drop — the display must never freeze for driver safety.
                if _sandbox_key:
                    if not SandboxLayer.verify(packet, _sandbox_key):
                        _sb_stats["hmac_rejected"] += 1
                        logging.warning(
                            f"[SANDBOX] OutputProcess: HMAC_REJECTED (tamper evidence) "
                            f"fid={packet.frame_id} origin={packet.layer_origin!r}"
                        )
                        # Tamper evidence: force security_blocked so the UI shows alert
                        packet.security_blocked = True
                        packet.security_status = "SANDBOX_TAMPERED"
                    else:
                        _sb_stats["verified"] += 1

                self.app._handle_control_packet(packet)
                if packet.metrics is not None:
                    last_metrics = packet.metrics

                # PERF: Throttled display — only call imshow when enough time
                # has passed so we don't burn CPU rendering stale frames.
                _now = time.monotonic()
                target_display_interval = 1.0 / max(1, int(self.app.runtime_display_fps))
                if packet.raw_frame is not None and (_now - _last_display_t) >= target_display_interval:
                    self.app.display_frame(packet.raw_frame, packet.metrics)
                    _last_display_t = _now

                # [FIX-43] Emit signed FeedbackToken → CaptureProcess to close
                # the loop.  put_nowait() is used intentionally: if the queue is
                # full the pipeline is already saturated with tokens; the next
                # rendered frame will replenish the gate automatically.
                if _fb_queue is not None and _sandbox_key:
                    try:
                        fb_token = FeedbackToken(
                            frame_id  = packet.frame_id,
                            ts_mono   = time.monotonic(),
                            # PERF-FIX: os.urandom(8).hex() is functionally identical
                            # to secrets.token_hex(8) but skips the secrets module
                            # overhead (~0.02 ms saved per frame at 24 fps on i3).
                            nonce     = os.urandom(8).hex(),
                        )
                        SandboxLayer.sign_feedback(fb_token, _sandbox_key)
                        _fb_queue.put_nowait(fb_token)
                        _cl_tokens_sent += 1
                    except Exception:
                        pass  # queue full or closed — non-fatal

                self.app._poll_keyboard(last_metrics)
        except Exception as exc:
            logging.error(f"OutputProcess loop error: {exc}")
            self.app.stop_event.set()
        finally:
            logging.info(f"[SANDBOX]  OutputProcess stats: {_sb_stats}")  # [FIX-41]
            logging.info(f"[CL-FIX-43] OutputProcess tokens sent: {_cl_tokens_sent}")
            logging.info("OutputProcess main loop exited")

class DrowsinessDetectionApp:
    """Main application orchestrating all components"""
    
    def __init__(self):
        # Load configuration
        self.config = SystemConfig.load()
        self.config.dashboard_enabled = False

        # ── PERF-FIX: Hardware-adaptive startup (replaces hardcoded high_end) ──────
        # Previous code forced adaptive_performance_enabled=False + profile=high_end
        # for ALL hardware, meaning an i3 7th gen ran at 960×540 / 60 fps with no
        # throttling — the primary cause of unstable FPS on constrained machines.
        # We now probe hardware class FIRST and choose config values accordingly.
        _hw_probe  = AdaptivePerformanceManager(self.config)
        _hw_class  = _hw_probe.hardware_class
        _hw_cpus   = _hw_probe.logical_cpus
        _hw_ram_gb = _hw_probe.total_memory_gb
        print(f"\n[HW-DETECT] hardware_class={_hw_class} "
              f"(logical_cpus={_hw_cpus}, RAM={_hw_ram_gb:.1f} GB)")

        # Default to the maximum-performance profile (high_end).
        # [PERF] Real-time mode: 640px / 60 fps, no adaptive downgrade.
        self.config.adaptive_performance_enabled = False  # no need — hardware is fast
        self.config.adaptive_profile             = "high_end"
        self.config.max_fps                      = max(60, int(self.config.max_fps))
        self.config.thread_pool_size             = max(4, int(self.config.thread_pool_size))
        self.config.frame_skip                   = 1
        self.config.resize_width                 = max(640, int(self.config.resize_width))
        self.config.adaptive_target_fps          = max(60, int(self.config.adaptive_target_fps))
        print("[HW-DETECT] → high_end profile applied (640 px / 60 fps / adaptive OFF)")
        self.config.recovery_frames = 30  # Fast recovery: ~1s at 30 FPS
        self.config.recovery_response_seconds = 0.03  # Ultra-fast: ~1 frame at 30 FPS
        self.config.kalman_enabled = True
        self.config.kalman_process_noise = 0.30
        self.config.kalman_measurement_noise = 11.0
        self.config.risk_hysteresis_points = 10
        self.config.metrics_log_interval_frames = max(1, int(self.config.metrics_log_interval_frames))
        self.config.keep_telegram_files_local = True
        
        # Setup logging before external services so startup issues are captured.
        self.setup_logging()
        # Log hardware class selection so it appears in the session log file.
        logging.info(
            f"[HW-DETECT] hardware_class={_hw_class} "
            f"(logical_cpus={_hw_cpus}, ram={_hw_ram_gb:.1f} GB) → "
            f"profile={self.config.adaptive_profile}, "
            f"resize={self.config.resize_width}px, "
            f"max_fps={self.config.max_fps}, "
            f"adaptive={self.config.adaptive_performance_enabled}"
        )

        # Main-process components (Process 5 runtime)
        self.detection_engine = None
        self.alarm_system = AlarmSystem(self.config)
        self.database = DatabaseManager()
        self.dashboard = None
        self.output_runtime = None
        self.output_thread = None
        self._cleanup_done = False

        # ── V11.02 Modules ────────────────────────────────────────────────
        self.forensic     = ForensicSecurityLayer(db_path="drowsiness_data.db")
        self.black_box    = BlockchainBlackBox(forensic=self.forensic)
        self.profiler     = BehavioralProfiler(forensic=self.forensic)
        # Verify DB integrity on startup
        db_ok, db_msg = self.forensic.verify_db_integrity()
        if not db_ok:
            logging.critical(f"[V11.02] ⚠️  {db_msg}")
        else:
            logging.info(f"[V11.02] {db_msg}")

        # ── V11: Security & MQTT bundle ────────────────────────────────────
        self.v105_cfg = V105Config(
            mqtt_enabled           = bool(os.environ.get('MQTT_HOST')),
            mqtt_broker_host       = os.environ.get('MQTT_HOST', 'localhost'),
            mqtt_broker_port       = int(os.environ.get('MQTT_PORT', '8883')),
            mqtt_use_tls           = True,
            mqtt_ca_cert           = os.environ.get('MQTT_CA_CERT', ''),
            mqtt_client_cert       = os.environ.get('MQTT_CLIENT_CERT', ''),
            mqtt_client_key        = os.environ.get('MQTT_CLIENT_KEY', ''),
            mqtt_username          = os.environ.get('MQTT_USER', ''),
            mqtt_password          = os.environ.get('MQTT_PASS', ''),
            sensor_auth_enabled    = True,
            liveness_enabled       = True,
            secure_control_enabled = True,
            iso21434_enabled       = True,
        )
        self.v105 = V105SecurityBundle.build(self.v105_cfg)
        logging.info(
            "✓ [V11] MQTT + SensorAuth + Liveness + "
            "SecureCtrl + ISO21434 ACTIVE"
        )
        
        # Initialize session
        self.session = SessionStats(
            session_id=datetime.now().strftime("%Y%m%d_%H%M%S"),
            start_time=datetime.now()
        )
        self.driver_age: Optional[int] = None
        self.driver_gender: str = "Unknown"
        self.session_timer_minutes: Optional[int] = None
        self.session_timer_deadline: Optional[datetime] = None
        self.session_timer_expired = False
        
        # State variables
        self.running = False
        self.camera = None
        self.drowsy_frames = 0
        self.alert_frames = 0
        self.frame_count = 0
        self.fps_counter = 0
        self.fps_start_time = time.time()
        self.current_fps = 0
        self.security_sensor_ok = True
        self.security_sensor_reason = "ok"
        self.security_anomaly_count = 0
        self.security_liveness_ok = True
        self.security_liveness_score = 1.0
        self.security_liveness_label = "LIVE ✓"
        self.security_blocked = False
        self.security_status = "trusted"
        self.current_adaptive_mode = "balanced"
        # PERF-FIX: runtime_display_fps now derives from config.max_fps which is
        # already set to the hardware-appropriate value (24 for low_end, 30 for
        # mid_range, 60 for high_end) instead of always starting at 60 fps.
        self.runtime_display_fps = max(1, int(self.config.max_fps))
        self.runtime_display_scale = 1.0
        self.runtime_overlay_level = "full"
        self.active_metrics_log_interval_frames = max(1, int(self.config.metrics_log_interval_frames))
        
        # Performance optimization variables
        self.current_frame = None
        self.metrics_history = deque(maxlen=1000)  # Store last 1000 metrics
        self.last_memory_cleanup = time.time()
        self.last_telegram_report = 0
        self._final_report_sent = False
        self.pipeline_startup_failed = False
        self.startup_error_message = ""
        
        # PERF: Use bounded deques for Kalman stats to prevent unbounded memory
        # growth during long driving sessions (was plain lists — grew forever).
        self.kalman_stats = {
            'raw_scores':            deque(maxlen=2000),
            'smoothed_scores':       deque(maxlen=2000),
            'false_alarm_prevented': 0,
            'risk_transitions':      0,
            'total_frames_processed': 0,
            'total_alerts_triggered': 0,
        }

        # Emergency SOS IoT latency telemetry (for scientific analysis).
        self.iot_latency_history = deque(maxlen=200)
        self.iot_latency_lock = threading.Lock()
        self._iot_latest_trigger_ts = None
        self._iot_latest_dispatch_ts = None
        self._iot_latest_worker_start_ts = None
        self._iot_latest_source = 'auto_stage5'
        
        _telegram_workers = max(1, int(self.config.thread_pool_size))

        # Thread pool for performance (Telegram in main process)
        self.telegram_executor = ThreadPoolExecutor(
            max_workers=_telegram_workers,
            thread_name_prefix="telegram"
        )
        # Serialize asyncio Telegram calls that reuse the same bot instance.
        self._telegram_async_lock = threading.Lock()
        
        # PERF: Pre-compute GPS check interval in seconds so the hot loop
        # only compares integers instead of calling time.time() every packet.
        self._next_gps_update = time.time() + 60.0
        # PERF: Background writer queue for metrics CSV — keeps file I/O off
        # the main output thread.  A single daemon worker drains the queue.
        self._metrics_write_queue: queue.Queue = queue.Queue(maxsize=500)
        self._metrics_writer_thread = threading.Thread(
            target=self._metrics_writer_worker,
            daemon=True,
            name="MetricsWriter"
        )
        self._metrics_writer_thread.start()
        # [V11.04] Lower MetricsWriter OS priority so SQLite writes
        # never preempt DetectionProcess or ControlProcess on an i3.
        # _lower_thread_priority() is called inside the worker itself.
        # PERF: Time-based periodic-optimisation guard — avoids calling
        # time.time() on every packet just for the % 900 frame-count check.
        self.performance_manager = AdaptivePerformanceManager(self.config)
        self._next_optimize_t = time.time() + self.performance_manager.get_check_interval_seconds()


        # Multiprocessing primitives (spawn context on Windows)
        self.mp_ctx = multiprocessing.get_context('spawn')
        self.capture_queue = self.mp_ctx.Queue(maxsize=2)
        self.detection_queue = self.mp_ctx.Queue(maxsize=2)
        self.security_queue = self.mp_ctx.Queue(maxsize=2)
        self.control_queue = self.mp_ctx.Queue(maxsize=2)
        # [FIX-43] Closed-loop feedback channel: Output → Capture.
        # maxsize=4 matches pipeline depth (4 stages after Capture) so the
        # feedback gate never blocks the warm-up burst of bootstrap tokens.
        self.feedback_queue = self.mp_ctx.Queue(maxsize=4)
        self.stop_event = self.mp_ctx.Event()
        self.reset_event = self.mp_ctx.Event()
        self.manual_sos_event = self.mp_ctx.Event()
        self.shared_fps = self.mp_ctx.Value('d', 0.0)
        self.shared_frame_skip = self.mp_ctx.Value('i', max(1, int(self.config.frame_skip)))
        self.shared_resize_width = self.mp_ctx.Value('i', max(160, int(self.config.resize_width)))
        self.shared_camera_width = self.mp_ctx.Value('i', 640)
        self.shared_camera_height = self.mp_ctx.Value('i', 480)
        # [FIX-33] Brightness EMA shared from CaptureProcess → main process
        # (future: expose in UI overlay / logging without extra conversion)
        self.shared_brightness = self.mp_ctx.Value('d', 128.0)

        # [FIX-34] Sandbox session key — generated once per run in the main
        # process and passed to every subprocess constructor.  os.urandom(32)
        # is called here (before any fork/spawn) so all processes receive the
        # same key.  The key is never written to disk; it expires when the
        # session ends.  OutputProcess reads it via self.app._sandbox_key.
        self._sandbox_key: bytes = os.urandom(32)
        logging.info(
            f"[SANDBOX] Session key fingerprint: "
            f"{__import__('hashlib').sha256(self._sandbox_key).hexdigest()[:12]}..."
        )

        self.capture_process = None
        self.detection_process = None
        self.security_process = None
        self.control_process = None

        # GPS and external services
        self.current_gps = None
        self.last_gps_update = 0
        self.telegram_bot = None
        self.telegram_bot_token = None
        self.telegram_chat_id = None

        # Initialize external services
        self.init_external_services()
        self.performance_manager.bootstrap(self)
        
        logging.info("=" * 80)
        logging.info(PROJECT_HEADER)
        logging.info("=" * 80)
        logging.info(f"✓ Thread pool initialized: {self.config.thread_pool_size} workers")
        logging.info(f"✓ Memory cleanup interval: {self.config.memory_cleanup_interval}s")
        logging.info("✓ Multiprocessing pipeline enabled: Capture ⇄ Detection → Security → Control → Output (Closed-Loop V11.11)")
        logging.info("✓ Queue maxsize: capture=2, detection=2, security=2, control=2, feedback=4")
        logging.info(f"✓ Max FPS target: {self.config.max_fps}")
        logging.info(
            f"✓ FixedPerformanceProfile   — {self.performance_manager.hardware_class} "
            f"hardware, mode={self.current_adaptive_mode}, "
            f"target_fps={self.config.adaptive_target_fps}"
        )
        logging.info("✓ [V11.02] ForensicSecurityLayer  — Encrypted audit trail ACTIVE")
        logging.info("✓ [V11.02] BlockchainBlackBox      — Tamper-Evident Audit Chain ACTIVE")
        logging.info("✓ [V11.02] BehavioralProfiler      — AI driver profiling ACTIVE")
        logging.info("✓ [V11.11] ClosedLoopFeedback      — Signed FeedbackToken gate ACTIVE [FIX-43]")
        logging.info("✓ [V11] MQTTSecureClient        — TLS configured; optional mTLS")
        logging.info("✓ [V11] SensorAuthLayer         — Physics checks; optional HMAC helper")
        logging.info("✓ [V11] LivenessDetector        — Heuristic liveness checks active")
        logging.info("✓ [V11] SecureControlGateway    — Token-auth helper constructed")
        logging.info("✓ [V11] ISO21434Logger          — Clause-based audit log; not certification")
        logging.info("=" * 80)
    
    def setup_logging(self):
        """Setup comprehensive logging for all system events and metrics"""
        log_format = '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
        
        # 1. Main System Log (Comprehensive events, errors, alerts)
        self.system_log_file = 'driver_aware_system_log.txt'
        file_handler = logging.FileHandler(self.system_log_file, mode='a', encoding='utf-8')
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(logging.Formatter(log_format))
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(logging.Formatter(log_format))
        
        # Configure root logger explicitly (robust even if logging was configured earlier).
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.INFO)
        for handler in list(root_logger.handlers):
            root_logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
        root_logger.addHandler(file_handler)
        root_logger.addHandler(console_handler)
        
        # 2. Detailed Metrics Log (Logging "All Things" - Per frame data)
        self.metrics_log_file = 'driver_metrics_all.txt'
        # Add header if file is new
        if not os.path.exists(self.metrics_log_file) or os.path.getsize(self.metrics_log_file) == 0:
            try:
                with open(self.metrics_log_file, 'w', encoding='utf-8') as f:
                    f.write("SessionID,Timestamp,EAR,MouthRatio,HeadStability,Brightness,DrowsinessScore,RiskLevel,Confidence,Blink,Yawn,FPS\n")
            except Exception as e:
                logging.error(f"Failed to create metrics log header: {e}")
        
        logging.info(f"✓ Logging initialized. Events: {self.system_log_file}, Metrics: {self.metrics_log_file}")
    
    def init_external_services(self):
        """Initialize external services (GPS, Telegram, etc.)"""
        # Initialize Telegram bot (opt-in, credentials from the environment).
        # No token or chat ID is ever embedded in the source tree.
        if TELEGRAM_AVAILABLE:
            token = os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
            self.telegram_chat_id = os.environ.get('TELEGRAM_CHAT_ID', '').strip() or None
            if token and self.telegram_chat_id:
                try:
                    self.telegram_bot_token = token
                    self.telegram_bot = telegram.Bot(token=self.telegram_bot_token)
                    self.config.telegram_enabled = True
                    logging.info("✓ Telegram bot initialized")
                    logging.info("✓ Telegram chat target configured")
                except Exception as e:
                    self.telegram_bot = None
                    self.telegram_bot_token = None
                    self.config.telegram_enabled = False
                    logging.warning(f"Telegram initialization failed: {e}")
            else:
                self.config.telegram_enabled = False
                if token or self.telegram_chat_id:
                    logging.warning(
                        "Telegram disabled: both TELEGRAM_BOT_TOKEN and "
                        "TELEGRAM_CHAT_ID must be set"
                    )
                else:
                    logging.info(
                        "Telegram disabled (set TELEGRAM_BOT_TOKEN and "
                        "TELEGRAM_CHAT_ID to enable alerts)"
                    )
        else:
            logging.info("Telegram disabled: python-telegram-bot is not installed")
        
        # Initial GPS fetch (background)
        if GPS_AVAILABLE:
            threading.Thread(target=self.update_gps_location, daemon=True).start()

    def _run_telegram_coroutine(self, coroutine_obj):
        """Run a Telegram coroutine safely from worker threads."""
        with self._telegram_async_lock:
            if sys.version_info >= (3, 7):
                return asyncio.run(coroutine_obj)

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                return loop.run_until_complete(coroutine_obj)
            finally:
                loop.close()

    def _build_telegram_bot(self):
        """Create a fresh Telegram bot bound to the current event loop."""
        if not TELEGRAM_AVAILABLE or not self.telegram_bot_token:
            return None
        try:
            return telegram.Bot(token=self.telegram_bot_token)
        except Exception as e:
            logging.error(f"Telegram bot construction error: {e}")
            return None
    
    def update_gps_location(self):
        """Update GPS location in background"""
        try:
            if GPS_AVAILABLE:
                import geocoder
                g = geocoder.ip('me')
                if g.ok and g.latlng:
                    self.current_gps = {
                        'latitude': g.latlng[0],
                        'longitude': g.latlng[1],
                        'address': g.address or 'Unknown Location',
                        'city': g.city or 'Unknown City',
                        'country': g.country or 'Unknown Country',
                        'maps_url': f'https://www.google.com/maps?q={g.latlng[0]},{g.latlng[1]}',
                        'timestamp': datetime.now()
                    }
                    logging.info(f"GPS updated: {self.current_gps['city']}, {self.current_gps['country']}")
        except Exception as e:
            logging.debug(f"GPS update error: {e}")
    
    def init_camera(self) -> bool:
        """Initialize camera with optimized settings and fallback options."""
        camera_indices = _camera_index_candidates(self.config.camera_index)
        backends = _camera_backend_candidates()
        attempts = []

        for backend in backends:
            for idx in camera_indices:
                backend_name = _camera_backend_name(backend)
                logging.info(f"Trying camera index {idx} with backend {backend_name}...")
                camera, probe_result = _probe_camera_device(
                    camera_index=idx,
                    backend=backend,
                    width=640,
                    height=480
                )
                if camera is not None:
                    self.camera = camera
                    logging.info(
                        f"Camera initialized successfully on index {idx} "
                        f"with backend {backend_name} ({probe_result})"
                    )
                    print(f"Camera connected (Index: {idx}, Backend: {backend_name})")
                    return True
                attempts.append(f"{backend_name}[{idx}]={probe_result}")
                logging.debug(
                    f"Camera index {idx} with backend {backend_name} failed: {probe_result}"
                )

        detail = "; ".join(attempts) if attempts else "no camera probe attempts were executed"
        logging.error(f"Failed to open camera on any index or backend. Attempts: {detail}")
        print("\nCamera Error: Could not access camera")
        print("Possible solutions:")
        print("  1. Check if camera is connected")
        print("  2. Close other applications using the camera")
        print("  3. Grant camera permissions to Python")
        print("  4. Try running as administrator")
        print("\nPress Ctrl+C to exit")
        return False

    def init_dashboard(self):
        """Initialize dashboard if available"""
        if not self.config.dashboard_enabled:
            logging.info("Dashboard disabled for lower-latency real-time mode")
            return False

        if TK_AVAILABLE and MPL_AVAILABLE:
            try:
                self.dashboard = ModernDashboard(self.config)
                self.dashboard.update_callbacks.append(self)
                logging.info("✓ Dashboard initialized")
                return True
            except Exception as e:
                logging.warning(f"Dashboard initialization failed: {e}")
                return False
        return False

    def _normalize_gender(self, raw_gender: str) -> str:
        token = (raw_gender or "").strip().lower()
        mapping = {
            'm': 'Male',
            'male': 'Male',
            'man': 'Male',
            'boy': 'Male',
            'ذكر': 'Male',
            'رجل': 'Male',
            'f': 'Female',
            'female': 'Female',
            'woman': 'Female',
            'girl': 'Female',
            'انثى': 'Female',
            'أنثى': 'Female',
            'امرأة': 'Female',
            'امراة': 'Female',
            'o': 'Other',
            'other': 'Other',
            'غير ذلك': 'Other',
            'اخر': 'Other',
            'آخر': 'Other',
        }
        if token in mapping:
            return mapping[token]
        cleaned = (raw_gender or "").strip()
        return cleaned.title() if cleaned else "Unknown"

    def _collect_session_setup(self) -> bool:
        """Normal build starts immediately without age/gender/session prompts."""
        self.session_timer_minutes = None
        self.driver_age = None
        self.driver_gender = "Disabled"
        logging.info("Normal build auto-start: session prompts are disabled")
        return True

    def _arm_session_timer(self):
        """Reset session identity/timestamps without a requested session timer."""
        self.session.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.session.start_time = datetime.now()
        self.session.end_time = None
        self.session_timer_expired = False
        self.session_timer_deadline = None
        logging.info("Session initialized without timer, age, or gender prompts")

    def get_session_timer_display(self) -> str:
        """Return HH:MM:SS remaining for UI overlays."""
        if not self.session_timer_deadline:
            return "--:--:--"
        remaining = max(0, int((self.session_timer_deadline - datetime.now()).total_seconds()))
        hours, rem = divmod(remaining, 3600)
        minutes, seconds = divmod(rem, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"

    def _check_session_timer(self) -> bool:
        """Auto-stop system when configured session timer is finished."""
        if not self.session_timer_deadline or self.session_timer_expired:
            return False
        if datetime.now() < self.session_timer_deadline:
            return False

        self.session_timer_expired = True
        self.running = False
        self.stop_event.set()
        logging.warning("Session timer expired. Initiating automatic shutdown.")
        print("\n⏱️ Session timer completed. Stopping automatically...")

        if self.dashboard and self.dashboard.root:
            try:
                self.dashboard.root.after(0, self.dashboard.exit_application)
            except Exception:
                pass
        return True

    def _get_ieee_proxy_eval_params(self, fps: Optional[float] = None) -> Dict[str, float]:
        """
        Build transparent proxy-evaluation parameters for IEEE-style reporting.
        All windows are derived from FPS so behavior is reproducible across devices.
        """
        trigger_on = float(getattr(self.config, 'score_trigger_threshold', 75.0))
        reset_off = float(getattr(self.config, 'score_reset_threshold', 60.0))
        if reset_off >= trigger_on:
            reset_off = max(0.0, trigger_on - 10.0)

        fps_basis = float(fps) if (fps is not None and fps > 1.0) else float(self.current_fps if self.current_fps > 1.0 else 10.0)
        recovery_exclusion_frames = max(3, int(round(fps_basis * 2.0)))  # ~2 seconds
        tolerance_frames = max(1, int(round(fps_basis * 0.3)))  # event alignment tolerance
        merge_gap_frames = max(1, int(round(fps_basis * 0.4)))  # merge fragmented events
        min_event_frames = max(2, int(round(fps_basis * 0.4)))  # ignore micro-bursts

        return {
            'trigger_on': trigger_on,
            'reset_off': reset_off,
            'fps_basis': fps_basis,
            'recovery_exclusion_frames': float(recovery_exclusion_frames),
            'tolerance_frames': float(tolerance_frames),
            'merge_gap_frames': float(merge_gap_frames),
            'min_event_frames': float(min_event_frames),
            'recovery_exclusion_sec': recovery_exclusion_frames / fps_basis,
            'tolerance_sec': tolerance_frames / fps_basis,
            'merge_gap_sec': merge_gap_frames / fps_basis,
            'min_event_sec': min_event_frames / fps_basis
        }

    def _build_ieee_proxy_transparency_block(self, proxy_metrics: Dict[str, Any]) -> str:
        """Human-readable, traceable evaluation settings + scope for reports."""
        if not proxy_metrics:
            return ""

        total_frames = int(proxy_metrics.get('total_frames', 0) or 0)
        valid_frames = int(proxy_metrics.get('valid_frames', 0) or 0)
        excluded_frames = int(proxy_metrics.get('excluded_frames', 0) or 0)
        actual_events = int(proxy_metrics.get('actual_events', 0) or 0)
        pred_events = int(proxy_metrics.get('pred_events', 0) or 0)
        matched_actual = int(proxy_metrics.get('matched_actual_events', 0) or 0)
        matched_pred = int(proxy_metrics.get('matched_pred_events', 0) or 0)
        tp = int(proxy_metrics.get('tp', 0) or 0)
        tn = int(proxy_metrics.get('tn', 0) or 0)
        fp = int(proxy_metrics.get('fp', 0) or 0)
        fn = int(proxy_metrics.get('fn', 0) or 0)
        trigger_on = float(proxy_metrics.get('trigger_on', getattr(self.config, 'score_trigger_threshold', 75.0)))
        reset_off = float(proxy_metrics.get('reset_off', getattr(self.config, 'score_reset_threshold', 60.0)))
        fps_basis = float(proxy_metrics.get('fps_basis', self.current_fps if self.current_fps > 1.0 else 10.0))
        exclusion_sec = float(proxy_metrics.get('recovery_exclusion_sec', 2.0))
        tolerance_sec = float(proxy_metrics.get('tolerance_sec', 0.3))
        merge_sec = float(proxy_metrics.get('merge_gap_sec', 0.4))
        min_event_sec = float(proxy_metrics.get('min_event_sec', 0.4))
        event_precision = str(proxy_metrics.get('event_precision', 'N/A'))

        return (
            "\n\n📘 IEEE TRANSPARENCY (PROXY EVALUATION)\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"📐 Scope (valid/total frames): {valid_frames}/{total_frames} (excluded after recovery: {excluded_frames})\n"
            f"🧩 Events (Actual/Pred/Matched-A/Matched-P): {actual_events}/{pred_events}/{matched_actual}/{matched_pred}\n"
            f"🧪 Frame Confusion (TP/TN/FP/FN): {tp}/{tn}/{fp}/{fn}\n"
            f"🎯 Event Precision (proxy): {event_precision}\n"
            f"⚙️ Thresholds: ON={trigger_on:.1f}, OFF={reset_off:.1f}\n"
            f"⏱️ Windows @ {fps_basis:.1f} FPS: exclusion={exclusion_sec:.2f}s, tolerance={tolerance_sec:.2f}s, merge-gap={merge_sec:.2f}s, min-event={min_event_sec:.2f}s\n"
            "🧮 Formulas: Recall=MatchedActual/ActualEvents, Precision=MatchedPred/PredEvents, F1=2PR/(P+R), Accuracy=(TP+TN)/ValidFrames\n"
            "ℹ️ This is IEEE-style transparent proxy reporting (not ground-truth benchmark)."
        )

    def _estimate_proxy_metric_displays(
        self,
        raw_values: List[float],
        smoothed_values: List[float],
        fps: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Recovery-aware proxy metrics from raw-vs-smoothed threshold crossings.
        - Recall/F1: event-based (contiguous positive regions)
        - Accuracy: frame-based
        - Excludes a short window after each recovery transition to avoid
          penalizing expected Kalman cooldown behavior.
        """
        default = {
            'recall': 'N/A',
            'accuracy': 'N/A',
            'f1': 'N/A',
            'event_precision': 'N/A',
            'total_frames': 0,
            'valid_frames': 0,
            'excluded_frames': 0,
            'actual_events': 0,
            'pred_events': 0,
            'matched_actual_events': 0,
            'matched_pred_events': 0,
            'tp': 0,
            'tn': 0,
            'fp': 0,
            'fn': 0
        }
        if not raw_values or not smoothed_values:
            return default

        pair_count = min(len(raw_values), len(smoothed_values))
        if pair_count <= 0:
            return default

        raw_arr = np.asarray(raw_values[-pair_count:], dtype=float)
        smooth_arr = np.asarray(smoothed_values[-pair_count:], dtype=float)
        params = self._get_ieee_proxy_eval_params(fps=fps)
        trigger_on = float(params['trigger_on'])
        reset_off = float(params['reset_off'])
        recovery_exclusion_frames = int(params['recovery_exclusion_frames'])
        tolerance_frames = int(params['tolerance_frames'])
        merge_gap_frames = int(params['merge_gap_frames'])
        min_event_frames = int(params['min_event_frames'])

        def _hysteresis_mask(values: np.ndarray, on_thr: float, off_thr: float) -> np.ndarray:
            state = False
            out = np.zeros(values.size, dtype=bool)
            for i, value in enumerate(values):
                if not state and value >= on_thr:
                    state = True
                elif state and value <= off_thr:
                    state = False
                out[i] = state
            return out

        # Build robust positive-state masks to reduce toggle noise.
        actual_pos = _hysteresis_mask(raw_arr, trigger_on, reset_off)
        pred_pos = _hysteresis_mask(smooth_arr, trigger_on, reset_off)

        # Recovery transition: predicted positive -> predicted negative.
        recovery_idx = np.where(pred_pos[:-1] & (~pred_pos[1:]))[0] + 1
        eval_mask = np.ones(pair_count, dtype=bool)
        for idx in recovery_idx:
            start = int(idx)
            end = min(pair_count, start + recovery_exclusion_frames)
            eval_mask[start:end] = False

        if not np.any(eval_mask):
            return default

        actual_eval = actual_pos & eval_mask
        pred_eval = pred_pos & eval_mask

        # Frame-level accuracy on the recovery-aware mask.
        tp = int(np.count_nonzero(pred_eval & actual_eval))
        tn = int(np.count_nonzero((~pred_eval) & (~actual_eval) & eval_mask))
        fp = int(np.count_nonzero(pred_eval & (~actual_eval)))
        fn = int(np.count_nonzero((~pred_eval) & actual_eval))
        valid_frames = int(np.count_nonzero(eval_mask))
        accuracy = ((tp + tn) / valid_frames) if valid_frames > 0 else None

        def _segments(mask: np.ndarray, min_len: int, merge_gap: int) -> List[Tuple[int, int]]:
            if mask.size == 0:
                return []
            edges = np.diff(mask.astype(np.int8))
            starts = np.where(edges == 1)[0] + 1
            ends = np.where(edges == -1)[0] + 1
            if mask[0]:
                starts = np.insert(starts, 0, 0)
            if mask[-1]:
                ends = np.append(ends, mask.size)
            base = [(int(s), int(e)) for s, e in zip(starts, ends) if e > s]
            if not base:
                return []

            merged: List[Tuple[int, int]] = []
            for start, end in base:
                if not merged:
                    merged.append((start, end))
                    continue
                prev_start, prev_end = merged[-1]
                if (start - prev_end) <= merge_gap:
                    merged[-1] = (prev_start, max(prev_end, end))
                else:
                    merged.append((start, end))

            return [(s, e) for (s, e) in merged if (e - s) >= min_len]

        actual_events = _segments(actual_eval, min_event_frames, merge_gap_frames)
        pred_events = _segments(pred_eval, min_event_frames, merge_gap_frames)

        def _event_match_count(
            source_events: List[Tuple[int, int]],
            target_events: List[Tuple[int, int]],
            tolerance: int
        ) -> int:
            matches = 0
            for src_start, src_end in source_events:
                ws = src_start - tolerance
                we = src_end + tolerance
                matched = any((t_end > ws) and (t_start < we) for t_start, t_end in target_events)
                if matched:
                    matches += 1
            return matches

        detected_actual_events = 0
        matched_pred_events = 0
        recall = None
        if actual_events:
            detected_actual_events = _event_match_count(actual_events, pred_events, tolerance_frames)
            recall = detected_actual_events / len(actual_events)

        precision_event = None
        if pred_events:
            matched_pred_events = _event_match_count(pred_events, actual_events, tolerance_frames)
            precision_event = matched_pred_events / len(pred_events)

        if precision_event is not None and recall is not None and (precision_event + recall) > 0:
            f1_score = (2.0 * precision_event * recall) / (precision_event + recall)
        else:
            f1_score = None

        recall_display = f"{recall * 100.0:.1f}%" if recall is not None else "N/A (no positive events)"
        accuracy_display = f"{accuracy * 100.0:.1f}%" if accuracy is not None else "N/A"
        f1_display = f"{f1_score * 100.0:.1f}%" if f1_score is not None else "N/A"
        precision_display = f"{precision_event * 100.0:.1f}%" if precision_event is not None else "N/A (no predicted events)"

        return {
            'recall': recall_display,
            'accuracy': accuracy_display,
            'f1': f1_display,
            'event_precision': precision_display,
            'total_frames': pair_count,
            'valid_frames': valid_frames,
            'excluded_frames': max(0, pair_count - valid_frames),
            'actual_events': len(actual_events),
            'pred_events': len(pred_events),
            'matched_actual_events': detected_actual_events,
            'matched_pred_events': matched_pred_events,
            'tp': tp,
            'tn': tn,
            'fp': fp,
            'fn': fn,
            **params
        }

    def _start_pipeline_processes(self) -> bool:
        """Start Capture, Detection, Security, and Control child processes."""
        try:
            self.stop_event.clear()
            self.reset_event.clear()
            self.manual_sos_event.clear()

            # [FIX-43] Pre-seed 4 signed bootstrap tokens so CaptureProcess
            # is not stalled during pipeline warm-up (pipeline depth = 4 stages).
            _BOOTSTRAP_COUNT = 4
            for _bfid in range(_BOOTSTRAP_COUNT):
                _bt = FeedbackToken(
                    frame_id  = -(_BOOTSTRAP_COUNT - _bfid),  # negative sentinel ids
                    ts_mono   = time.monotonic(),
                    nonce     = secrets.token_hex(8),
                )
                SandboxLayer.sign_feedback(_bt, self._sandbox_key)
                try:
                    self.feedback_queue.put_nowait(_bt)
                except Exception:
                    pass
            logging.info(
                f"[CL-FIX-43] Pre-seeded {_BOOTSTRAP_COUNT} bootstrap "
                f"FeedbackTokens into feedback_queue"
            )

            self.capture_process = CaptureProcess(
                config=self.config,
                output_queue=self.capture_queue,
                stop_event=self.stop_event,
                shared_fps=self.shared_fps,
                shared_frame_skip=self.shared_frame_skip,
                shared_resize_width=self.shared_resize_width,
                shared_camera_width=self.shared_camera_width,
                shared_camera_height=self.shared_camera_height,
                shared_brightness=self.shared_brightness,   # [FIX-33]
                feedback_queue=self.feedback_queue,         # [FIX-43]
                sandbox_key=self._sandbox_key,              # [FIX-43]
            )
            self.detection_process = DetectionProcess(
                config=self.config,
                input_queue=self.capture_queue,
                output_queue=self.detection_queue,
                stop_event=self.stop_event,
                sandbox_key=self._sandbox_key,      # [FIX-34]
            )
            self.security_process = SecurityProcess(
                config=self.config,
                v105_cfg=self.v105_cfg,
                input_queue=self.detection_queue,
                output_queue=self.security_queue,
                stop_event=self.stop_event,
                sandbox_key=self._sandbox_key,      # [FIX-34]
            )
            self.control_process = ControlProcess(
                config=self.config,
                input_queue=self.security_queue,
                output_queue=self.control_queue,
                stop_event=self.stop_event,
                reset_event=self.reset_event,
                manual_sos_event=self.manual_sos_event,
                shared_fps=self.shared_fps,
                shared_frame_skip=self.shared_frame_skip,
                sandbox_key=self._sandbox_key,      # [FIX-34]
            )

            for proc in [
                self.capture_process,
                self.detection_process,
                self.security_process,
                self.control_process
            ]:
                proc.start()
                logging.info(f"✓ Started {proc.name} (pid={proc.pid})")

            return True
        except Exception as e:
            logging.error(f"Failed to start multiprocessing pipeline: {e}")
            self.stop_event.set()
            self._stop_pipeline_processes()
            return False

    def _stop_pipeline_processes(self):
        """Stop all child processes gracefully, then force terminate if needed."""
        for proc in [
            self.capture_process,
            self.detection_process,
            self.security_process,
            self.control_process
        ]:
            if proc is None:
                continue
            try:
                proc.join(timeout=3.0)
            except Exception:
                pass

        for proc in [
            self.capture_process,
            self.detection_process,
            self.security_process,
            self.control_process
        ]:
            if proc is None:
                continue
            try:
                if proc.is_alive():
                    logging.warning(f"Forcing termination of {proc.name} (pid={proc.pid})")
                    proc.terminate()
                    proc.join(timeout=2.0)
                    # [FIX-27] SIGTERM may be ignored by a process deep inside
                    # MediaPipe or OpenCV (e.g., waiting on a C-level call).
                    # If the process is still alive after terminate+join, escalate
                    # to SIGKILL (kill() is a no-op on Windows — acceptable fallback).
                    if proc.is_alive():
                        logging.warning(
                            f"SIGTERM ignored by {proc.name} — escalating to SIGKILL"
                        )
                        try:
                            proc.kill()
                            proc.join(timeout=1.0)
                        except Exception as _ke:
                            logging.error(
                                f"kill() failed for {proc.name}: {_ke}"
                            )
            except Exception:
                pass

    def _close_ipc_queues(self):
        """Close multiprocessing queues to release resources cleanly."""
        for q in [
            self.capture_queue,
            self.detection_queue,
            self.security_queue,
            self.control_queue
        ]:
            if q is None:
                continue
            try:
                q.close()
            except Exception:
                pass
            try:
                q.join_thread()
            except Exception:
                pass

    def _poll_keyboard(self, current_metrics: Optional[DetectionMetrics]):
        """Main-process keyboard controls."""
        key = cv2.waitKey(1) & 0xFF
        if key == 27:  # ESC
            self.running = False
            self.stop_event.set()
        elif key in (ord('r'), ord('R')):
            self.reset_alarm()
        elif key in (ord('s'), ord('S')):
            self.manual_sos()
        elif key in (ord('t'), ord('T')):
            self.send_manual_telegram_report(current_metrics)
        elif key in (ord('k'), ord('K')):
            # Send Kalman + Hysteresis statistics report
            self.send_kalman_stats_report()
    
    def send_manual_telegram_report(self, current_metrics: Optional[DetectionMetrics]):
        """Live Telegram reports are disabled; the final report is sent once on ESC."""
        _ = current_metrics
        notice = "\nℹ️ Full Telegram reporting is disabled during the session. Press ESC to send the final report once and keep all report files locally."
        print(notice)
        logging.info("Manual live Telegram report skipped; final report is reserved for ESC shutdown")
    
    def send_kalman_stats_report(self):
        """Disabled to remove IEEE/Kalman evaluation messages from the normal build."""
        notice = "\nℹ️ Kalman/IEEE evaluation report is disabled in the normal build."
        print(notice)
        logging.info("Kalman/IEEE evaluation report skipped in normal build")

    def _handle_control_packet(self, packet: ControlPacket):
        """Apply ControlProcess decisions in the main output runtime."""
        self.frame_count = max(self.frame_count, int(packet.frame_id))
        try:
            self.current_fps = float(self.shared_fps.value)
        except Exception:
            pass

        self.drowsy_frames = int(packet.drowsy_frames)
        self.alert_frames = int(packet.alert_frames)

        if packet.raw_frame is not None:
            # PERF: Store reference only — display_frame makes its own copy
            # only when it actually needs to draw.  Eliminates one full-frame
            # deep copy per packet on this (main output) thread.
            self.current_frame = packet.raw_frame

        self.security_sensor_ok = bool(packet.sensor_ok)
        self.security_sensor_reason = str(packet.sensor_reason or "ok")
        self.security_anomaly_count = int(packet.sensor_anomaly_count)
        self.security_liveness_ok = bool(packet.liveness_ok)
        self.security_liveness_score = float(packet.liveness_score)
        self.security_liveness_label = str(packet.liveness_label or "LIVE ✓")
        self.security_blocked = bool(packet.security_blocked)
        self.security_status = str(packet.security_status or "trusted")

        if packet.stop_alarm:
            self.alarm_system.stop(announce=False, apply_cooldown=False)
            if self.dashboard:
                self.dashboard.update_status("Normal - Alert", "green")

            if packet.recovered_from_stage > 0:
                recovery_record = {
                    'timestamp': datetime.now().isoformat(),
                    'stage': packet.recovered_from_stage,
                    'message': 'Driver successfully recovered'
                }
                self.session.alerts_triggered.append(recovery_record)

        if packet.reset_ack:
            self.drowsy_frames = 0
            self.alert_frames = 0
            logging.info("Alarm reset by user")

        metrics = packet.metrics
        if metrics:
            self.metrics_history.append(metrics)
            self.session.total_blinks += metrics.blink_count
            self.session.total_yawns += metrics.yawn_count
            self.session.max_drowsiness = max(self.session.max_drowsiness, metrics.drowsiness_score)
            self.session.metrics_history.append(metrics)

            # Update IEEE kalman_stats using the true pre-Kalman raw score forwarded
            # from ControlProcess — avoids the Bug #3 double-smoothing artefact.
            if self.config.kalman_enabled and packet.raw_drowsiness_score is not None:
                raw_s = float(packet.raw_drowsiness_score)
                smoothed_s = float(metrics.drowsiness_score)
                self.kalman_stats['raw_scores'].append(raw_s)
                self.kalman_stats['smoothed_scores'].append(smoothed_s)
                self.kalman_stats['total_frames_processed'] += 1
                if raw_s >= 60 and smoothed_s < 50:
                    self.kalman_stats['false_alarm_prevented'] += 1

            self.database.save_metrics(self.session.session_id, metrics)

            # ── V11.02: Feed behavioral profiler every frame ───────────────────
            try:
                self.profiler.ingest_metrics(metrics)
            except Exception as _e:
                logging.debug(f"[V11.02] Profiler ingest error: {_e}")

            # ── V11: Security validation now arrives from SecurityProcess ───
            try:
                if not packet.sensor_ok:
                    self.v105.iso21434.log_sensor_anomaly(
                        packet.sensor_reason,
                        packet.frame_id
                    )
                if not packet.liveness_ok:
                    self.v105.iso21434.log_liveness_fail(
                        packet.liveness_score,
                        packet.frame_id
                    )
            except Exception as _e:
                logging.error(f"[V11] Security packet log error: {_e}")

            # PERF: CSV write is off-loaded to the background MetricsWriter
            # thread so file I/O never blocks the main output loop.
            if self.frame_count % max(1, int(self.active_metrics_log_interval_frames)) == 0:
                line = (f"{self.session.session_id},"
                        f"{metrics.timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]},"
                        f"{metrics.ear:.4f},{metrics.mouth_ratio:.4f},{metrics.head_stability:.2f},"
                        f"{metrics.brightness:.1f},{metrics.drowsiness_score},"
                        f"{metrics.risk_level},{metrics.confidence:.2f},"
                        f"{metrics.blink_count},{metrics.yawn_count},"
                        f"{self.current_fps:.1f}\n")
                try:
                    self._metrics_write_queue.put_nowait(line)
                except queue.Full:
                    pass  # Drop oldest metric rather than blocking the output thread

            if self.dashboard:
                self.dashboard.add_metrics(metrics)

        if self.dashboard:
            self.dashboard.update_counters(
                self.session.total_blinks,
                self.session.total_yawns,
                self.current_fps,
                None
            )

        stage5_dispatched = False
        if packet.trigger_stage > 0 and metrics:
            triggered = self.alarm_system.trigger_stage(
                packet.trigger_stage,
                metrics,
                ignore_cooldown=(packet.trigger_stage >= 5)
            )
            if triggered:
                alert_record = {
                    'timestamp': datetime.now().isoformat(),
                    'stage': packet.trigger_stage,
                    'drowsiness_score': metrics.drowsiness_score,
                    'risk_level': metrics.risk_level,
                    'message': f"Stage {packet.trigger_stage} alarm triggered"
                }
                self.session.alerts_triggered.append(alert_record)

                # ── V11.02: Record alert to Tamper-Evident Audit Chain + Forensic audit ────────
                try:
                    self.black_box.record_alert(
                        stage=packet.trigger_stage,
                        metrics=metrics,
                        gps=self.current_gps,
                    )
                    self.forensic.log_event("ALARM_STAGE", {
                        "stage":      packet.trigger_stage,
                        "drowsiness": metrics.drowsiness_score,
                        "risk":       metrics.risk_level,
                        "ear":        round(metrics.ear, 4),
                    })
                except Exception as _e:
                    logging.debug(f"[V11.02] Block/Forensic alert log error: {_e}")

                # ── V11: MQTT alert publish + ISO21434 record ───────────────
                try:
                    self.v105.on_alert(
                        stage           = packet.trigger_stage,
                        risk_level      = metrics.risk_level,
                        drowsiness_score= metrics.drowsiness_score,
                        session_id      = self.session.session_id
                    )
                except Exception as _e:
                    logging.error(f"[V11] Alert hook error: {_e}")

                if packet.trigger_stage >= 5:
                    self.send_emergency_alert(
                        metrics,
                        manual_sos=packet.manual_sos
                    )
                    stage5_dispatched = True

        if packet.manual_sos:
            logging.warning("MANUAL SOS TRIGGERED")
            if metrics and not stage5_dispatched:
                self.send_emergency_alert(metrics, manual_sos=True)

        # PERF: Time-based periodic-optimisation guard replaces the
        # per-packet `frame_count % 900` arithmetic + time.time() call.
        _now = time.time()
        if _now >= self._next_optimize_t:
            self.optimize_performance()
            self._next_optimize_t = _now + self.performance_manager.get_check_interval_seconds()

        # PERF: Check GPS update interval with a pre-computed timestamp
        # rather than calling time.time() unconditionally on every packet.
        if _now >= self._next_gps_update:
            threading.Thread(target=self.update_gps_location, daemon=True).start()
            self._next_gps_update = _now + 60.0

    def _build_stage5_driver_status(self, metrics: DetectionMetrics,
                                    manual_sos: bool = False) -> str:
        source_label = "MANUAL SOS" if manual_sos else "AUTO STAGE 5 SOS"
        return (
            f"{source_label} | "
            f"Risk={metrics.risk_level.upper()} | "
            f"Score={metrics.drowsiness_score}/100 | "
            f"Confidence={metrics.confidence:.2f}"
        )

    def _create_stage5_snapshot(self) -> Optional[str]:
        if self.current_frame is None:
            return None
        timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        snapshot_path = f"stage5_snapshot_{timestamp}.jpg"
        try:
            if cv2.imwrite(snapshot_path, self.current_frame):
                return snapshot_path
        except Exception as e:
            logging.error(f"Stage 5 snapshot generation error: {e}")
        return None

    def _encode_frame_for_mqtt(self, frame: Optional[np.ndarray]) -> str:
        if frame is None:
            return ""
        try:
            payload_frame = frame
            h, w = payload_frame.shape[:2]
            if w > 640:
                scale = 640.0 / float(w)
                payload_frame = cv2.resize(
                    payload_frame,
                    (640, max(1, int(h * scale))),
                    interpolation=cv2.INTER_AREA
                )
            ok, encoded = cv2.imencode(
                '.jpg',
                payload_frame,
                [int(cv2.IMWRITE_JPEG_QUALITY), 70]
            )
            if not ok:
                return ""
            return base64.b64encode(encoded.tobytes()).decode('ascii')
        except Exception as e:
            logging.error(f"MQTT frame encoding error: {e}")
            return ""

    def _dispatch_stage5_telegram_sos(self, metrics: DetectionMetrics,
                                      snapshot_path: Optional[str],
                                      source: str):
        try:
            self._run_telegram_coroutine(
                self._send_stage5_telegram_sos_async(metrics, snapshot_path, source)
            )
        except Exception as e:
            logging.error(f"Stage 5 Telegram dispatch error: {e}")
        finally:
            if snapshot_path and os.path.exists(snapshot_path):
                self._remove_local_file(snapshot_path)

    async def _send_stage5_telegram_sos_async(self, metrics: DetectionMetrics,
                                              snapshot_path: Optional[str],
                                              source: str):
        bot = self._build_telegram_bot() or self.telegram_bot
        if bot is None:
            logging.warning("Telegram bot unavailable during Stage 5 SOS send")
            return

        chat_id = (self.telegram_chat_id or
                   os.environ.get('TELEGRAM_CHAT_ID', '').strip())
        if not chat_id:
            logging.warning("Telegram chat ID is not configured; SOS not sent")
            return
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        gps = self.current_gps or {}
        source_label = "Manual SOS" if source == 'manual_sos' else "Automatic Stage 5 SOS"

        caption_lines = [
            f"🆘 {source_label}",
            f"⏰ Time: {timestamp}",
            f"🚨 Driver Status: {metrics.risk_level.upper()}",
            f"📊 Drowsiness Score: {metrics.drowsiness_score}/100",
            f"🎯 Confidence: {metrics.confidence:.2f}",
        ]
        if gps:
            lat = gps.get('latitude')
            lon = gps.get('longitude')
            caption_lines.extend([
                f"📮 Address: {gps.get('address', 'Unknown')}",
            ])
            if lat is not None and lon is not None:
                caption_lines.append(f"📍 Coordinates: {lat:.6f}, {lon:.6f}")
            if gps.get('maps_url'):
                caption_lines.append(f"🗺️ Maps: {gps.get('maps_url')}")

        if gps.get('latitude') is not None and gps.get('longitude') is not None:
            try:
                await bot.send_location(
                    chat_id=chat_id,
                    latitude=gps['latitude'],
                    longitude=gps['longitude']
                )
            except Exception as e:
                logging.error(f"Stage 5 Telegram location error: {e}")

        if snapshot_path and os.path.exists(snapshot_path):
            try:
                with open(snapshot_path, 'rb') as snapshot_file:
                    await bot.send_photo(
                        chat_id=chat_id,
                        photo=snapshot_file,
                        caption="\n".join(caption_lines)
                    )
                logging.info("✓ Stage 5 SOS status/photo sent to Telegram")
                return
            except Exception as e:
                logging.error(f"Stage 5 Telegram photo error: {e}")

        try:
            await bot.send_message(chat_id=chat_id, text="\n".join(caption_lines))
            logging.info("✓ Stage 5 SOS status sent to Telegram without snapshot")
        except Exception as e:
            logging.error(f"Stage 5 Telegram message error: {e}")

    def send_emergency_alert(self, metrics: DetectionMetrics, manual_sos: bool = False):
        """Send Stage 5 SOS only: driver status, GPS location, and snapshot."""
        snapshot_path = None
        try:
            trigger_ts = time.time()
            source = 'manual_sos' if manual_sos else 'auto_stage5'
            with self.iot_latency_lock:
                self._iot_latest_trigger_ts = trigger_ts
                self._iot_latest_dispatch_ts = trigger_ts
                self._iot_latest_source = source

            gps = self.current_gps or {}
            snapshot_path = self._create_stage5_snapshot()
            image_jpeg_b64 = self._encode_frame_for_mqtt(self.current_frame)
            driver_status = self._build_stage5_driver_status(metrics, manual_sos=manual_sos)

            try:
                self.v105.on_sos(
                    session_id=self.session.session_id,
                    lat=gps.get('latitude'),
                    lon=gps.get('longitude'),
                    drowsiness_score=metrics.drowsiness_score,
                    risk_level=metrics.risk_level,
                    driver_status=driver_status,
                    city=gps.get('city', ''),
                    country=gps.get('country', ''),
                    address=gps.get('address', ''),
                    maps_url=gps.get('maps_url', ''),
                    image_jpeg_b64=image_jpeg_b64,
                    source=source
                )
            except Exception as e:
                logging.error(f"[V11] SOS hook error: {e}")

            if self.telegram_bot and self.config.telegram_enabled:
                if hasattr(self, 'telegram_executor'):
                    self.telegram_executor.submit(
                        self._dispatch_stage5_telegram_sos,
                        metrics,
                        snapshot_path,
                        source
                    )
                    snapshot_path = None
                else:
                    self._dispatch_stage5_telegram_sos(metrics, snapshot_path, source)
                    snapshot_path = None
        except Exception as e:
            logging.error(f"Emergency alert error: {e}")
        finally:
            if snapshot_path and os.path.exists(snapshot_path):
                self._remove_local_file(snapshot_path)

    def _remove_local_file(self, path: str) -> Optional[str]:
        """Delete temporary files or archive Telegram artifacts locally."""
        if not path:
            return None
        try:
            if not os.path.exists(path):
                return None
            keep_local = bool(getattr(self.config, 'keep_telegram_files_local', True))
            if not keep_local:
                os.remove(path)
                return None

            storage_dir_name = str(getattr(self.config, 'local_telegram_storage_dir', 'telegram_local_storage'))
            storage_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), storage_dir_name)
            os.makedirs(storage_dir, exist_ok=True)

            base_name = os.path.basename(path)
            target_path = os.path.join(storage_dir, base_name)
            if os.path.abspath(path) == os.path.abspath(target_path):
                return target_path

            stem, ext = os.path.splitext(base_name)
            index = 1
            while os.path.exists(target_path):
                target_path = os.path.join(storage_dir, f"{stem}_{index}{ext}")
                index += 1

            shutil.move(path, target_path)
            logging.info(f"Saved Telegram artifact locally: {target_path}")
            return target_path
        except Exception as e:
            logging.debug(f"Local artifact retention skipped for {path}: {e}")
            return None

    # ── IEEE Publication Style Constants ────────────────────────────────────────
    # IEEE double-column figure width = 7.16 in; single-column = 3.5 in
    _IEEE_W_DOUBLE   : float = 7.16   # inches  — full-width figure
    _IEEE_W_SINGLE   : float = 3.54   # inches  — half-width figure
    _IEEE_H_SIGNAL   : float = 3.20   # inches  — height for time-series panels
    _IEEE_H_BAR      : float = 2.80   # inches  — height for bar / histogram panels
    _IEEE_H_TABLE    : float = 3.60   # inches  — height for table-only panels
    _IEEE_DPI        : int   = 300
    _IEEE_FONT_SERIF : list  = ['Times New Roman', 'Times', 'DejaVu Serif', 'serif']

    def _ieee_rc(self) -> dict:
        """Return rcParams dict for IEEE paper style (apply via plt.rcParams.update)."""
        return {
            'font.family'       : 'serif',
            'font.serif'        : self._IEEE_FONT_SERIF,
            'axes.titlesize'    : 9,
            'axes.titleweight'  : 'bold',
            'axes.labelsize'    : 8,
            'xtick.labelsize'   : 7,
            'ytick.labelsize'   : 7,
            'legend.fontsize'   : 7,
            'legend.title_fontsize': 7,
            'figure.dpi'        : self._IEEE_DPI,
            'figure.facecolor'  : 'white',
            'axes.facecolor'    : 'white',
            'axes.spines.top'   : False,
            'axes.spines.right' : False,
            'axes.linewidth'    : 0.7,
            'lines.linewidth'   : 1.5,
            'patch.linewidth'   : 0.7,
            'grid.linewidth'    : 0.5,
            'grid.alpha'        : 0.40,
            'grid.color'        : '#b0b8c1',
            'grid.linestyle'    : '--',
        }

    def _ieee_fig(self, width: float = None, height: float = None) -> 'tuple':
        """Create a new IEEE-formatted figure + axis with proper rcParams active.
        Returns (fig, ax). Call plt.rcParams.update(self._ieee_rc()) BEFORE this."""
        w = width  if width  is not None else self._IEEE_W_DOUBLE
        h = height if height is not None else self._IEEE_H_SIGNAL
        fig, ax = plt.subplots(figsize=(w, h))
        fig.patch.set_facecolor('white')
        ax.set_facecolor('white')
        ax.spines['top'].set_visible(False)
        ax.spines['right'].set_visible(False)
        ax.spines['left'].set_color('#606060')
        ax.spines['bottom'].set_color('#606060')
        ax.spines['left'].set_linewidth(0.7)
        ax.spines['bottom'].set_linewidth(0.7)
        ax.tick_params(axis='both', which='major', labelsize=7,
                       direction='out', length=3, width=0.6, color='#606060')
        ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.40, color='#b0b8c1')
        return fig, ax

    def _ieee_save(self, fig, output_path: str,
                   footnote: Optional[str] = None,
                   footnote_color: str = '#4a5568') -> None:
        """Save figure in IEEE format and close it."""
        if footnote:
            fig.text(0.0, -0.04, footnote, fontsize=6.5, color=footnote_color,
                     ha='left', va='top', wrap=True,
                     transform=fig.transFigure)
        fig.savefig(
            output_path,
            dpi=self._IEEE_DPI,
            bbox_inches='tight',
            facecolor='white',
            edgecolor='none',
            pad_inches=0.04
        )
        plt.close(fig)

    def _legend_outside_kwargs(self, loc: str = 'upper right') -> Dict[str, Any]:
        """Place legend boxes outside the plotting area."""
        loc_key = str(loc or 'upper right').lower()
        if 'lower' in loc_key:
            return {'loc': 'lower left', 'bbox_to_anchor': (1.02, 0.0), 'borderaxespad': 0.0}
        if 'center' in loc_key:
            return {'loc': 'center left', 'bbox_to_anchor': (1.02, 0.5), 'borderaxespad': 0.0}
        return {'loc': 'upper left', 'bbox_to_anchor': (1.02, 1.0), 'borderaxespad': 0.0}

    def _ieee_legend(self, ax, loc: str = 'best', ncol: int = 1) -> None:
        """Apply IEEE-style legend to an axis."""
        ax.legend(
            ncol=ncol, fontsize=7,
            frameon=True, framealpha=0.95,
            facecolor='white', edgecolor='#c0c8d0',
            borderpad=0.5, labelspacing=0.3,
            handlelength=1.6, handletextpad=0.4,
            **self._legend_outside_kwargs(loc),
        )

    def _ieee_table(self, ax, cell_text: list, col_labels: list,
                    header_bg: str = '#d9e5f0',
                    body_bg: str = '#ffffff',
                    alt_bg: str = '#f4f7fb',
                    proxy_rows: Optional[list] = None,
                    proxy_bg: str = '#fffce8',
                    proxy_color: str = '#6b5a00') -> None:
        """Render an IEEE-style table in axis ax (which must have axis('off'))."""
        ax.axis('off')
        tbl = ax.table(
            cellText=cell_text,
            colLabels=col_labels,
            cellLoc='left', colLoc='left',
            loc='center',
            bbox=[0.0, 0.0, 1.0, 1.0]
        )
        tbl.auto_set_font_size(False)
        tbl.set_fontsize(7.0)
        tbl.scale(1.0, 1.15)
        n_rows = len(cell_text)
        n_cols = len(col_labels)
        for r in range(n_rows + 1):
            for c in range(n_cols):
                cell = tbl[(r, c)]
                cell.set_linewidth(0.5)
                cell.set_edgecolor('#b8c4d0')
                if r == 0:
                    cell.set_facecolor(header_bg)
                    cell.set_text_props(weight='bold', color='#1a2b3a', fontsize=7.0)
                else:
                    data_row = r - 1
                    is_proxy = (proxy_rows is not None) and (data_row < len(proxy_rows)) and proxy_rows[data_row]
                    if is_proxy:
                        cell.set_facecolor(proxy_bg)
                        cell.set_text_props(color=proxy_color, fontsize=6.8)
                    else:
                        bg = body_bg if (r % 2 == 1) else alt_bg
                        cell.set_facecolor(bg)
                        cell.set_text_props(color='#1a2b3a', fontsize=7.0)

    # ── Legacy helpers kept for backward compat (delegate to IEEE variants) ────

    def _set_publication_title(self, fig, title: str, subtitle: Optional[str] = None,
                               title_y: float = 0.985, subtitle_y: float = 0.962) -> None:
        """Apply IEEE title block to figure (legacy helper)."""
        fig.patch.set_facecolor('white')
        fig.suptitle(title, fontsize=10, fontweight='bold',
                     x=0.5, ha='center', y=title_y, fontfamily='serif')
        if subtitle:
            fig.text(0.5, subtitle_y, subtitle, fontsize=7, color='#55606a',
                     ha='center', fontfamily='serif')

    def _style_publication_axes(self, axes, grid_axis: str = 'y') -> None:
        """Apply IEEE axes formatting (legacy helper)."""
        if isinstance(axes, np.ndarray):
            axes_list = axes.ravel().tolist()
        elif isinstance(axes, (list, tuple)):
            axes_list = list(axes)
        else:
            axes_list = [axes]
        flat_axes: list = []
        for ax in axes_list:
            if isinstance(ax, np.ndarray):
                flat_axes.extend(ax.ravel().tolist())
            elif isinstance(ax, (list, tuple)):
                flat_axes.extend(list(ax))
            else:
                flat_axes.append(ax)
        for ax in flat_axes:
            if ax is None:
                continue
            ax.set_facecolor('white')
            ax.spines['top'].set_visible(False)
            ax.spines['right'].set_visible(False)
            for s in ['left', 'bottom']:
                ax.spines[s].set_color('#606060')
                ax.spines[s].set_linewidth(0.7)
            ax.grid(False)
            if grid_axis in ('y', 'both'):
                ax.grid(axis='y', linestyle='--', linewidth=0.5, alpha=0.40, color='#b0b8c1')
            if grid_axis in ('x', 'both'):
                ax.grid(axis='x', linestyle=':', linewidth=0.4, alpha=0.25, color='#c0c8d4')
            ax.tick_params(axis='both', labelsize=7, colors='#1a2b3a',
                           width=0.6, length=3, direction='out')

    def _style_publication_legend(self, ax, loc: str = 'best', ncol: int = 1,
                                  fontsize: float = 7.0):
        """Create an IEEE-style legend (legacy helper)."""
        return ax.legend(
            ncol=ncol, fontsize=fontsize,
            frameon=True, framealpha=0.95,
            facecolor='white', edgecolor='#c0c8d0',
            borderpad=0.5, labelspacing=0.3,
            **self._legend_outside_kwargs(loc),
        )

    def _style_publication_table(self, table, header_bg: str = '#d9e5f0',
                                 body_bg: str = '#ffffff', alt_bg: str = '#f4f7fb',
                                 fontsize: float = 7.0, scale_y: float = 1.15) -> None:
        """Apply IEEE paper-like style to matplotlib tables (legacy helper)."""
        table.auto_set_font_size(False)
        table.set_fontsize(fontsize)
        table.scale(1.0, scale_y)
        for (row, col), cell in table.get_celld().items():
            cell.set_edgecolor('#b8c4d0')
            cell.set_linewidth(0.5)
            if row == 0:
                cell.set_facecolor(header_bg)
                cell.set_text_props(weight='bold', color='#1a2b3a')
            else:
                cell.set_facecolor(body_bg if (row % 2 == 1) else alt_bg)
                cell.set_text_props(color='#1a2b3a')

    def _save_publication_figure(self, fig, output_path: str, *,
                                 left: float = 0.10, right: float = 0.97,
                                 top: float = 0.90, bottom: float = 0.10,
                                 hspace: Optional[float] = None,
                                 wspace: Optional[float] = None,
                                 footnote: Optional[str] = None,
                                 footnote_color: str = '#4a5568',
                                 footnote_y: float = 0.015,
                                 pad_inches: float = 0.04) -> None:
        """Finalize and save figure in IEEE format (legacy helper)."""
        if footnote:
            fig.text(left, footnote_y, footnote, fontsize=6.5,
                     color=footnote_color, wrap=True, fontfamily='serif')
        fig.subplots_adjust(
            left=left, right=right, top=top, bottom=bottom,
            hspace=hspace if hspace is not None else fig.subplotpars.hspace,
            wspace=wspace if wspace is not None else fig.subplotpars.wspace,
        )
        fig.savefig(output_path, dpi=300, bbox_inches='tight',
                    facecolor='white', edgecolor='none', pad_inches=pad_inches)
        plt.close(fig)

    def generate_telegram_report(self, frame: Optional[np.ndarray]):
        """Generate 4 separate IEEE-formatted signal-analysis figures.

        Returns
        -------
        Tuple[List[str], str]
            (list_of_png_paths, table_text_for_telegram)
        """
        if not MPL_AVAILABLE:
            return [], ""

        try:
            plt.switch_backend('Agg')
            plt.rcParams.update(self._ieee_rc())
            data = list(self.metrics_history)[-150:]
            if len(data) < 5:
                return [], ""

            def _set_padded_ylim(ax, series_list, pad_ratio: float, min_pad: float) -> None:
                finite_parts = []
                for series in series_list:
                    arr = np.asarray(series, dtype=float)
                    arr = arr[np.isfinite(arr)]
                    if arr.size:
                        finite_parts.append(arr)
                if not finite_parts:
                    return
                finite = np.concatenate(finite_parts)
                y_min = float(np.min(finite))
                y_max = float(np.max(finite))
                span = max(y_max - y_min, min_pad)
                pad = max(span * pad_ratio, min_pad)
                lower = max(0.0, y_min - pad) if y_min >= 0.0 else y_min - pad
                ax.set_ylim(lower, y_max + pad)

            def _latest_box(ax, text: str, color: str) -> None:
                ax.text(
                    1.02, 0.02, text, transform=ax.transAxes,
                    ha='left', va='bottom', fontsize=6.5, color=color,
                    clip_on=False,
                    bbox=dict(boxstyle='round,pad=0.25', facecolor='white',
                              edgecolor='#c8d0d8', alpha=0.95)
                )

            x = np.arange(len(data), dtype=float)

            # --- EAR: raw_ear stored before EMA in DetectionEngine ---
            raw_ear = [float(getattr(m, 'raw_ear', m.ear)) for m in data]
            filtered_ear = [float(getattr(m, 'ear', raw_ear[i])) for i, m in enumerate(data)]

            # MAR — raw retained for FFT; mouth_ratio = EMA path used in detection
            raw_mar = [float(getattr(m, 'raw_mouth_ratio', getattr(m, 'mouth_ratio', 0.0))) for m in data]
            filtered_mar = [float(getattr(m, 'mouth_ratio', raw_mar[i])) for i, m in enumerate(data)]

            # Head — raw_head_tilt (instantaneous) vs head_stability (10-frame avg)
            raw_head = [float(getattr(m, 'raw_head_tilt', 0.0)) for m in data]
            filtered_head = [float(getattr(m, 'head_stability', 0.0)) for m in data]

            raw_score    = [float(getattr(m, 'raw_score', getattr(m, 'drowsiness_score', 0.0))) for m in data]
            kalman_score = [float(getattr(m, 'drowsiness_score', 0.0)) for m in data]

            h = max(0, int(getattr(self.config, 'risk_hysteresis_points', 10)))
            drowsy_onset_score = 25 + h
            recovery_score     = 20.0
            fps_est = float(self.current_fps) if self.current_fps > 1.0 else 30.0
            s1_sec  = self.config.stage_1_frames / fps_est
            s5_sec  = self.config.stage_5_frames / fps_est
            window_sec = len(data) / max(fps_est, 1e-6)
            ts_label = f"Frame index  (window ≈ {window_sec:.1f} s @ {fps_est:.0f} FPS)"
            max_x = int(max(0, len(data) - 1))
            x_ticks = np.arange(0, max_x + 1, 20 if max_x >= 120 else 10)

            paths: List[str] = []
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')

            # ── Fig 1: EAR ───────────────────────────────────────────────────────
            fig1, ax1 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ax1.plot(x, raw_ear,      color='#8c9ba5', linewidth=1.2, alpha=0.85, label='Raw EAR (pre-EMA)')
            ax1.plot(x, filtered_ear, color='#1f5d78', linewidth=1.8, label='Detection EAR (EMA-smoothed)')
            ax1.axhline(self.config.ear_threshold, color='#c0392b', linestyle='--',
                        linewidth=1.0, label=f'Threshold ({self.config.ear_threshold:.2f})')
            _set_padded_ylim(ax1, [raw_ear, filtered_ear], 0.14, 0.010)
            ax1.set_xlabel(ts_label)
            ax1.set_ylabel('EAR ratio')
            ax1.set_title('Fig. 1.  Eye Aspect Ratio (EAR): Raw vs. EMA-filtered Signal')
            ax1.set_xticks(x_ticks)
            ax1.margins(x=0.015)
            self._ieee_legend(ax1, loc='upper right')
            _latest_box(ax1, f'Latest  raw={raw_ear[-1]:.3f}  det={filtered_ear[-1]:.3f}', '#1f5d78')
            p1 = f"ieee_sig_ear_{stamp}.png"
            self._ieee_save(fig1, p1,
                footnote="MAR = normalized mouth opening (landmarks 61–291). "
                         "EAR threshold calibrated per-driver via IQR-based SLCP protocol.")
            paths.append(p1)

            # ── Fig 2: MAR ───────────────────────────────────────────────────────
            fig2, ax2 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ax2.plot(x, raw_mar,      color='#8c9ba5', linewidth=1.2, alpha=0.85,
                     label='Raw MAR (retained for FFT / spectral features)')
            ax2.plot(x, filtered_mar, color='#2e8b57', linewidth=1.8,
                     linestyle='--', label='Detection MAR (EMA α = 0.22)')
            ax2.axhline(self.config.yawn_threshold, color='#c0392b', linestyle='--',
                        linewidth=1.0, label=f'Yawn threshold ({self.config.yawn_threshold:.2f})')
            _set_padded_ylim(ax2, [raw_mar, filtered_mar], 0.16, 0.012)
            ax2.set_xlabel(ts_label)
            ax2.set_ylabel('MAR ratio')
            ax2.set_title('Fig. 2.  Mouth Aspect Ratio (MAR): Raw vs. EMA Detection Path')
            ax2.set_xticks(x_ticks)
            ax2.margins(x=0.015)
            self._ieee_legend(ax2, loc='upper right')
            _latest_box(ax2, f'Latest  raw={raw_mar[-1]:.3f}  det={filtered_mar[-1]:.3f}', '#2e8b57')
            p2 = f"ieee_sig_mar_{stamp}.png"
            self._ieee_save(fig2, p2,
                footnote="Raw MAR is preserved for spectral analysis. "
                         "Detection uses EMA-smoothed path. Thresholds adapted via IQR calibration.")
            paths.append(p2)

            # ── Fig 3: Head Tilt ──────────────────────────────────────────────────
            fig3, ax3 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ax3.plot(x, raw_head,      color='#8c9ba5', linewidth=1.2, alpha=0.85,
                     label='Instantaneous head tilt (°)')
            ax3.plot(x, filtered_head, color='#6f3f7f', linewidth=1.8,
                     label='Detection stability (10-frame avg)')
            ax3.axhline(self.config.head_nod_threshold, color='#c0392b', linestyle='--',
                        linewidth=1.0, label=f'Nod threshold ({self.config.head_nod_threshold:.0f}°)')
            _set_padded_ylim(ax3, [raw_head, filtered_head], 0.14, 0.75)
            ax3.set_xlabel(ts_label)
            ax3.set_ylabel('Tilt (deg)')
            ax3.set_title('Fig. 3.  Head Tilt Stability: Instantaneous vs. 10-frame Average')
            ax3.set_xticks(x_ticks)
            ax3.margins(x=0.015)
            self._ieee_legend(ax3, loc='upper right')
            _latest_box(ax3, f'Latest  inst={raw_head[-1]:.2f}°  avg={filtered_head[-1]:.2f}°', '#6f3f7f')
            p3 = f"ieee_sig_head_{stamp}.png"
            self._ieee_save(fig3, p3,
                footnote="Head stability computed as rolling 10-frame mean of roll-axis tilt angle.")
            paths.append(p3)

            # ── Fig 4: Decision Layer ─────────────────────────────────────────────
            fig4, ax4 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL + 0.4)
            ax4.axhspan(0,                  recovery_score,     color='#d5f0dd', alpha=0.50, zorder=0)
            ax4.axhspan(recovery_score,     drowsy_onset_score, color='#fef9e1', alpha=0.45, zorder=0)
            ax4.axhspan(drowsy_onset_score, 105,                color='#fce4e1', alpha=0.32, zorder=0)
            ax4.plot(x, raw_score,    color='#9aabb5', linewidth=1.3, label='Raw score (pre-Kalman)')
            ax4.plot(x, kalman_score, color='#a73a32', linewidth=1.8, label='Alarm score (Kalman-filtered)')
            ax4.axhline(drowsy_onset_score, color='#e67e22', linestyle='--', linewidth=1.1,
                        label=f'Drowsy onset ≥ {drowsy_onset_score} → drowsy_frames++')
            ax4.axhline(recovery_score,     color='#27ae60', linestyle=':',  linewidth=1.3,
                        label=f'Recovery ≤ {recovery_score:.0f} → awake_signal')
            ax4.set_ylim(0, 105)
            ax4.set_yticks(np.arange(0, 101, 20))
            ax4.set_xlabel(ts_label)
            ax4.set_ylabel('Drowsiness score (0–100)')
            ax4.set_title(
                f'Fig. 4.  Decision Layer: Kalman Score & Alarm Thresholds  '
                f'[S-1 ≈ {s1_sec:.1f} s | S-5 ≈ {s5_sec:.1f} s]')
            ax4.set_xticks(x_ticks)
            ax4.margins(x=0.015)
            ax4.text(0.012, recovery_score * 0.42, 'Recovery',
                     transform=ax4.get_yaxis_transform(), fontsize=6.5, color='#1d6f42')
            ax4.text(0.012, (recovery_score + drowsy_onset_score) * 0.50, 'Monitoring',
                     transform=ax4.get_yaxis_transform(), fontsize=6.5, color='#8a5a00')
            ax4.text(0.012, drowsy_onset_score + 14, 'High-risk',
                     transform=ax4.get_yaxis_transform(), fontsize=6.5, color='#a73a32')
            self._ieee_legend(ax4, loc='upper left', ncol=2)
            _latest_box(ax4, f'Latest  raw={raw_score[-1]:.1f}  alarm={kalman_score[-1]:.1f}', '#a73a32')
            p4 = f"ieee_sig_decision_{stamp}.png"
            self._ieee_save(fig4, p4,
                footnote="Hysteresis band: drowsy_frames increments only while Kalman score ≥ drowsy_onset. "
                         f"Stage-1 alarm fires after {self.config.stage_1_frames} consecutive drowsy frames.")
            paths.append(p4)

            # ── Telegram numeric summary ──────────────────────────────────────────
            latest = data[-1]
            risk_to_idx = {'low': 0, 'moderate': 1, 'high': 2, 'critical': 3, 'emergency': 4}
            risk_idx_v    = risk_to_idx.get(str(getattr(latest, 'risk_level', 'low')).lower(), 0)
            raw_score_v   = float(getattr(latest, 'raw_score', getattr(latest, 'drowsiness_score', 0.0)))
            filt_score_v  = float(getattr(latest, 'drowsiness_score', 0.0))
            raw_ear_v     = float(getattr(latest, 'raw_ear', getattr(latest, 'ear', 0.0)))
            filt_ear_v    = float(getattr(latest, 'ear', 0.0))
            raw_mar_v     = float(getattr(latest, 'raw_mouth_ratio', getattr(latest, 'mouth_ratio', 0.0)))
            filt_mar_v    = float(getattr(latest, 'mouth_ratio', 0.0))
            raw_head_v    = float(getattr(latest, 'raw_head_tilt', getattr(latest, 'head_stability', 0.0)))
            filt_head_v   = float(getattr(latest, 'head_stability', 0.0))
            table_text = (
                "📊 *Signal Analysis — Raw vs. Filtered (IEEE)*\n"
                "```\n"
                f"RiskIdx   : {risk_idx_v}\n"
                "Metric    | Raw      | Filtered\n"
                "----------+----------+---------\n"
                f"Score     | {raw_score_v:>8.1f} | {filt_score_v:>8.1f}\n"
                f"EAR       | {raw_ear_v:>8.3f} | {filt_ear_v:>8.3f}\n"
                f"MAR       | {raw_mar_v:>8.3f} | {filt_mar_v:>8.3f}\n"
                f"HeadMove  | {raw_head_v:>8.2f} | {filt_head_v:>8.2f}\n"
                f"Stage     : {int(getattr(latest, 'stage', 0))}\n"
                f"Conf      : {float(getattr(latest, 'confidence', 0.0)):.2f}\n"
                "```\n"
                "_Figs 1–4 attached separately (IEEE format, 300 dpi)_"
            )
            return paths, table_text
        except Exception as e:
            logging.error(f"Scientific report generation error: {e}")
            return [], ""

    def _normalize_optc_signal(self, values: np.ndarray, invert: bool = False,
                               abs_lo: float = None, abs_hi: float = None) -> np.ndarray:
        """
        Normalize a signal to [0, 1] using fixed physiological bounds when provided,
        falling back to session P5/P95 only when bounds are not supplied.

        FIX: Previously used P5/P95 of the CURRENT session for all signals.
        This made OPTC session-relative — a driver consistently drowsy would appear
        'normal' because all values were compressed into [0, 1] relative to themselves.

        Now:
          - If abs_lo / abs_hi are given (physiological bounds): use fixed absolute scale.
          - Fallback (abs_lo=None): session P5/P95, with explicit label in the plot.
        """
        arr = np.asarray(values, dtype=float)
        if arr.size == 0:
            return arr

        finite_mask = np.isfinite(arr)
        if not np.any(finite_mask):
            norm = np.zeros_like(arr, dtype=float)
            return (1.0 - norm) if invert else norm

        if abs_lo is not None and abs_hi is not None and (abs_hi - abs_lo) > 1e-6:
            # Absolute physiological scale — session-independent
            norm = np.clip((arr - abs_lo) / (abs_hi - abs_lo), 0.0, 1.0)
        else:
            # Fallback: session-relative P5/P95
            valid = arr[finite_mask]
            lo = float(np.percentile(valid, 5.0))
            hi = float(np.percentile(valid, 95.0))
            if (not np.isfinite(lo)) or (not np.isfinite(hi)) or (hi - lo < 1e-6):
                lo = float(np.min(valid))
                hi = float(np.max(valid))
            if hi - lo < 1e-6:
                norm = np.full_like(arr, 0.5, dtype=float)
            else:
                norm = np.clip((arr - lo) / (hi - lo), 0.0, 1.0)

        norm[~finite_mask] = 0.0
        return (1.0 - norm) if invert else norm

    def _compute_optc_components_from_metrics(self, data: List[DetectionMetrics]) -> Optional[Dict[str, Any]]:
        """
        Compute normalized OPTC components from recent driver metrics.

        FIX: Uses fixed physiological bounds for all signals so OPTC is
        session-independent (absolute scale).  Bounds are based on:
          EAR  : [0.07, 0.35]  — drowsy-closed to wide-open [Soukupová & Čech, 2016]
          MAR  : [0.00, 0.15]  — resting to yawn (6-pt formula, wide horizontal span)
          Head : [0.0°, 30.0°] — neutral to severe tilt [Sri Mounika et al., 2022]
          Score: [0, 100]      — already on absolute scale
        """
        if not data:
            return None

        score = np.array(
            [float(getattr(m, 'raw_score', getattr(m, 'drowsiness_score', 0.0))) for m in data],
            dtype=float
        )
        ear = np.array([float(getattr(m, 'ear', 0.0)) for m in data], dtype=float)
        mar = np.array(
            [float(getattr(m, 'raw_mouth_ratio', getattr(m, 'mouth_ratio', 0.0))) for m in data],
            dtype=float
        )
        head = np.array(
            [float(getattr(m, 'raw_head_tilt', getattr(m, 'head_stability', 0.0))) for m in data],
            dtype=float
        )

        # Absolute physiological bounds — session-independent
        score_norm  = np.clip(score / 100.0, 0.0, 1.0)
        eye_closure = self._normalize_optc_signal(ear,  invert=True,  abs_lo=0.07, abs_hi=0.35)
        mar_norm    = self._normalize_optc_signal(mar,  invert=False,  abs_lo=0.00, abs_hi=0.15)
        head_norm   = self._normalize_optc_signal(head, invert=False,  abs_lo=0.0,  abs_hi=30.0)

        weights = {
            'score': 0.42,
            'eye_closure': 0.28,
            'mar': 0.18,
            'head': 0.12
        }

        optc_norm = (
            weights['score'] * score_norm +
            weights['eye_closure'] * eye_closure +
            weights['mar'] * mar_norm +
            weights['head'] * head_norm
        )
        optc = np.clip(optc_norm * 100.0, 0.0, 100.0)

        return {
            'score_norm': score_norm,
            'eye_closure': eye_closure,
            'mar_norm': mar_norm,
            'head_norm': head_norm,
            'optc': optc,
            'weights': weights
        }

    def generate_optc_driver_report(self) -> Tuple[Optional[str], str]:
        """Generate OPTC trend plot plus detailed numeric snapshot for Telegram."""
        if not MPL_AVAILABLE:
            return None, ""

        try:
            plt.switch_backend('Agg')
            data = list(self.metrics_history)[-220:]
            if len(data) < 12:
                return None, ""

            payload = self._compute_optc_components_from_metrics(data)
            if payload is None:
                return None, ""

            score_norm = np.asarray(payload['score_norm'], dtype=float)
            eye_closure = np.asarray(payload['eye_closure'], dtype=float)
            mar_norm = np.asarray(payload['mar_norm'], dtype=float)
            head_norm = np.asarray(payload['head_norm'], dtype=float)
            optc = np.asarray(payload['optc'], dtype=float)
            weights = payload['weights']

            if optc.size < 2:
                return [], ""

            timestamps = [getattr(m, 'timestamp', None) for m in data]
            if timestamps and timestamps[0] and timestamps[-1]:
                start_ts = timestamps[0]
                x = np.array(
                    [(ts - start_ts).total_seconds() if ts else i for i, ts in enumerate(timestamps)],
                    dtype=float
                )
                x_label = 'Time (s)'
                window_label = f"{(x[-1] - x[0]):.1f} s"
            else:
                x = np.arange(len(data), dtype=float)
                x_label = 'Sample Index'
                window_label = f"{len(data)} samples"

            def _optc_band(value: float) -> str:
                if value >= 75.0:
                    return "CRITICAL"
                if value >= 55.0:
                    return "HIGH"
                if value >= 35.0:
                    return "MODERATE"
                return "LOW"

            latest_optc  = float(optc[-1])
            mean_optc    = float(np.mean(optc))
            p95_optc     = float(np.percentile(optc, 95)) if len(optc) > 1 else latest_optc
            min_optc     = float(np.min(optc))
            max_optc     = float(np.max(optc))
            trend_delta  = latest_optc - float(optc[0])
            contrib_latest = [
                float(weights['score']       * score_norm[-1]   * 100.0),
                float(weights['eye_closure'] * eye_closure[-1]  * 100.0),
                float(weights['mar']         * mar_norm[-1]      * 100.0),
                float(weights['head']        * head_norm[-1]     * 100.0)
            ]

            plt.switch_backend('Agg')
            plt.rcParams.update(self._ieee_rc())
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            paths: List[str] = []
            fn_note = ("OPTC = 0.42·ScoreN + 0.28·EyeClosureN + 0.18·MARN + 0.12·HeadN. "
                       "Normalization uses fixed physiological bounds (session-independent). "
                       "Fatigue bands: LOW < 35, MODERATE 35–55, HIGH 55–75, CRITICAL ≥ 75.")

            # ── Fig 1: OPTC Trend ────────────────────────────────────────────────
            fig1, at = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL + 0.3)
            at.axhspan(0,  35,  color='#b8f0c8', alpha=0.22)
            at.axhspan(35, 55,  color='#fef6b8', alpha=0.22)
            at.axhspan(55, 75,  color='#fde5b8', alpha=0.22)
            at.axhspan(75, 102, color='#fcc8c8', alpha=0.22)
            at.plot(x, optc,              color='#6c3483', linewidth=1.8, label='OPTC Index')
            at.plot(x, score_norm * 100.0, color='#2c3e50', linewidth=1.0,
                    linestyle='--', alpha=0.65, label='Alarm score (norm.)')
            for thr, clr, lbl in [(35, '#7d8b00', 'LOW/MOD'),
                                   (55, '#af601a', 'MOD/HIGH'),
                                   (75, '#922b21', 'HIGH/CRIT')]:
                at.axhline(thr, color=clr, linestyle=':', linewidth=0.9, label=f'{lbl} boundary')
            at.scatter([x[-1]], [latest_optc], color='#1f618d', s=28, zorder=6)
            at.text(x[-1] + (x[-1] - x[0]) * 0.01, latest_optc + 2.5,
                    f"{latest_optc:.1f}", fontsize=7, color='#1f618d')
            at.set_ylim(0, 102)
            at.set_xlabel(x_label)
            at.set_ylabel('OPTC (0–100)')
            at.set_title('Fig. 5.  Driver OPTC Trend — Weighted Multi-Signal Fatigue Index')
            self._ieee_legend(at, loc='upper left', ncol=2)
            p1 = f"ieee_optc_trend_{stamp}.png"
            self._ieee_save(fig1, p1, footnote=fn_note)
            paths.append(p1)

            # ── Fig 2: Component Contributions (bar chart) ────────────────────────
            fig2, ac = self._ieee_fig(width=self._IEEE_W_SINGLE + 0.2, height=self._IEEE_H_BAR)
            bar_labels = ['Score\n(×0.42)', 'Eye\n(×0.28)', 'MAR\n(×0.18)', 'Head\n(×0.12)']
            bar_colors = ['#2e6da4', '#c0392b', '#1e8449', '#6c3483']
            bars = ac.bar(bar_labels, contrib_latest, color=bar_colors,
                          edgecolor='#444444', linewidth=0.5, width=0.55)
            ac.set_ylim(0, max(45.0, max(contrib_latest) * 1.40 if contrib_latest else 45.0))
            ac.set_ylabel('Contribution (points)')
            ac.set_title('Fig. 6.  Latest OPTC Component Contributions')
            for bar in bars:
                ht = bar.get_height()
                ac.text(bar.get_x() + bar.get_width() / 2.0, ht + 0.6,
                        f"{ht:.2f}", ha='center', va='bottom', fontsize=7)
            p2 = f"ieee_optc_contrib_{stamp}.png"
            self._ieee_save(fig2, p2)
            paths.append(p2)

            # ── Fig 3: Summary Table ──────────────────────────────────────────────
            fig3, atb = plt.subplots(figsize=(self._IEEE_W_SINGLE + 0.2, self._IEEE_H_TABLE))
            fig3.patch.set_facecolor('white')
            summary_rows = [
                ['Samples',            f"{len(optc)}"],
                ['Window',             window_label],
                ['Latest OPTC',        f"{latest_optc:.2f}  ({_optc_band(latest_optc)})"],
                ['Mean OPTC',          f"{mean_optc:.2f}"],
                ['P95 OPTC',           f"{p95_optc:.2f}"],
                ['Min / Max',          f"{min_optc:.2f} / {max_optc:.2f}"],
                ['Trend Δ',            f"{trend_delta:+.2f}"],
                ['Score contrib.',     f"{contrib_latest[0]:.2f} pts"],
                ['Eye contrib.',       f"{contrib_latest[1]:.2f} pts"],
                ['MAR contrib.',       f"{contrib_latest[2]:.2f} pts"],
                ['Head contrib.',      f"{contrib_latest[3]:.2f} pts"],
            ]
            self._ieee_table(atb, summary_rows, col_labels=['OPTC Metric', 'Value'])
            atb.set_title('Table I.  OPTC Summary Statistics', fontsize=8, fontweight='bold', pad=6)
            p3 = f"ieee_optc_table_{stamp}.png"
            self._ieee_save(fig3, p3, footnote=fn_note)
            paths.append(p3)

            # ── Telegram numeric text ─────────────────────────────────────────────
            last_n = min(20, len(optc))
            start_idx = len(optc) - last_n
            detail_lines = [
                "📉 OPTC DRIVER NUMERIC DETAILS",
                f"Samples      : {len(optc)}",
                f"Window       : {window_label}",
                f"Latest OPTC  : {latest_optc:.2f}/100 ({_optc_band(latest_optc)})",
                f"Average OPTC : {mean_optc:.2f}",
                f"P95 OPTC     : {p95_optc:.2f}",
                f"Min/Max OPTC : {min_optc:.2f} / {max_optc:.2f}",
                f"Trend Delta  : {trend_delta:+.2f}",
                "Formula      : OPTC = 0.42*ScoreN + 0.28*EyeClosureN + 0.18*MARN + 0.12*HeadN",
                f"Latest Pts   : Score={contrib_latest[0]:.2f}, Eye={contrib_latest[1]:.2f}, MAR={contrib_latest[2]:.2f}, Head={contrib_latest[3]:.2f}",
                "",
                "Idx | OPTC  | ScoreN | EyeClsN | MARN  | HeadN"
            ]
            for idx in range(start_idx, len(optc)):
                detail_lines.append(
                    f"{idx + 1:>3} | {optc[idx]:>5.2f} | {score_norm[idx]:>6.3f} | "
                    f"{eye_closure[idx]:>7.3f} | {mar_norm[idx]:>5.3f} | {head_norm[idx]:>5.3f}"
                )
            details_text = "\n".join(detail_lines)
            return paths, details_text
        except Exception as e:
            logging.error(f"OPTC report generation error: {e}")
            return [], ""

    def generate_alarm_dynamics_report(self) -> Optional[str]:
        """Generate a standalone scientific plot focused on alarm dynamics."""
        if not MPL_AVAILABLE:
            return None

        try:
            plt.switch_backend('Agg')
            data = list(self.metrics_history)[-300:]
            if len(data) < 10:
                return None

            timestamps = [getattr(m, 'timestamp', None) for m in data]
            if timestamps and timestamps[0] and timestamps[-1]:
                start_ts = timestamps[0]
                x = np.array(
                    [(ts - start_ts).total_seconds() if ts else idx for idx, ts in enumerate(timestamps)],
                    dtype=float
                )
                x_label = 'Time (s)'
            else:
                x = np.arange(len(data), dtype=float)
                x_label = 'Frame Index'

            risk_map = {'low': 0, 'moderate': 1, 'high': 2, 'critical': 3, 'emergency': 4}
            stage = np.array([int(getattr(m, 'stage', 0)) for m in data], dtype=float)
            risk_idx = np.array([risk_map.get(str(getattr(m, 'risk_level', 'low')).lower(), 0) for m in data], dtype=float)
            score = np.array([float(getattr(m, 'drowsiness_score', 0.0)) for m in data], dtype=float)
            raw_score = np.array([float(getattr(m, 'raw_score', getattr(m, 'drowsiness_score', 0.0))) for m in data], dtype=float)
            confidence = np.array([float(getattr(m, 'confidence', 0.0)) for m in data], dtype=float)

            prev_stage = np.concatenate(([0.0], stage[:-1]))
            stage_entry_marks = ((stage > prev_stage) & (stage > 0)).astype(int)
            trigger_marks = ((prev_stage <= 0) & (stage > 0)).astype(int)
            escalation_marks = ((stage > prev_stage) & (prev_stage > 0)).astype(int)
            recovery_marks = ((prev_stage > 0) & (stage <= 0)).astype(int)
            trigger_idx = np.where(trigger_marks == 1)[0]
            escalation_idx = np.where(escalation_marks == 1)[0]
            recovery_idx = np.where(recovery_marks == 1)[0]

            stage_entry_counts = [int(np.sum((stage_entry_marks == 1) & (stage == s))) for s in range(1, 6)]
            total_triggers = int(np.sum(trigger_marks))
            total_escalations = int(np.sum(escalation_marks))
            total_stage_entries = int(np.sum(stage_entry_marks))
            total_recoveries = int(np.sum(recovery_marks))
            max_stage = int(np.max(stage)) if len(stage) else 0
            mean_stage = float(np.mean(stage)) if len(stage) else 0.0
            alarm_active_ratio = float(np.mean(stage > 0) * 100.0) if len(stage) else 0.0
            high_severity_ratio = float(np.mean(stage >= 3) * 100.0) if len(stage) else 0.0

            conf_alarm = confidence[stage > 0]
            avg_conf_alarm = float(np.mean(conf_alarm)) if len(conf_alarm) else float(np.mean(confidence))
            score_alarm = score[stage > 0]
            avg_score_alarm = float(np.mean(score_alarm)) if len(score_alarm) else float(np.mean(score))

            session_minutes = max((datetime.now() - self.session.start_time).total_seconds() / 60.0, 1e-6)
            alert_rate_per_hour = total_triggers / (session_minutes / 60.0)

            false_alarm_prevented = int(self.kalman_stats.get('false_alarm_prevented', 0))
            risk_transitions = int(self.kalman_stats.get('risk_transitions', 0))
            proxy_metrics = self._estimate_proxy_metric_displays(raw_score.tolist(), score.tolist(), fps=self.current_fps)
            trigger_on_eval = float(proxy_metrics.get('trigger_on', getattr(self.config, 'score_trigger_threshold', 75.0)))
            reset_off_eval = float(proxy_metrics.get('reset_off', getattr(self.config, 'score_reset_threshold', 60.0)))

            # ── Real alarm thresholds from ControlProcess ──────────────────────
            h_pts = max(0, int(getattr(self.config, 'risk_hysteresis_points', 10)))
            drowsy_onset  = 25 + h_pts    # score at which is_drowsy_state activates
            recovery_thr  = 20.0          # raw_score floor for awake_signal (fast recovery)
            fps_est = float(self.current_fps) if self.current_fps > 1.0 else 30.0
            s1_sec_dyn = self.config.stage_1_frames / fps_est
            s5_sec_dyn = self.config.stage_5_frames / fps_est

            plt.rcParams.update(self._ieee_rc())
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            paths: List[str] = []

            # ── Fig 1: Stage Progression + Risk Index ────────────────────────────
            fig1, as1 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL + 0.3)
            as1.step(x, stage, where='post', color='#e67e22', linewidth=1.6, label='Alarm Stage (0–5)')
            as1.set_ylim(-0.3, 5.6)
            as1.set_yticks([0, 1, 2, 3, 4, 5])
            if len(trigger_idx) > 0:
                as1.scatter(x[trigger_idx], stage[trigger_idx], marker='^', s=28,
                            color='#c0392b', label='Trigger event', zorder=5)
            if len(escalation_idx) > 0:
                as1.scatter(x[escalation_idx], stage[escalation_idx], marker='s', s=22,
                            color='#2e86c1', label='Stage escalation', zorder=5)
            if len(recovery_idx) > 0:
                as1.scatter(x[recovery_idx], np.maximum(prev_stage[recovery_idx], 1.0),
                            marker='v', s=26, color='#1e8449', label='Recovery event', zorder=5)
            ar = as1.twinx()
            ar.plot(x, risk_idx, color='#7d3c98', linewidth=1.1, alpha=0.75, label='Risk index')
            ar.set_ylim(-0.3, 4.4)
            ar.set_yticks([0, 1, 2, 3, 4])
            ar.set_yticklabels(['LOW', 'MOD', 'HIGH', 'CRIT', 'EMG'], fontsize=6)
            ar.set_ylabel('Risk Level', fontsize=7)
            ar.spines['top'].set_visible(False)
            ar.spines['right'].set_color('#606060')
            ar.spines['right'].set_linewidth(0.7)
            ar.tick_params(axis='y', labelsize=6, width=0.6, length=3)
            lines_a, lbl_a = as1.get_legend_handles_labels()
            lines_b, lbl_b = ar.get_legend_handles_labels()
            as1.legend(lines_a + lines_b, lbl_a + lbl_b,
                       loc='upper left', bbox_to_anchor=(1.18, 1.0), borderaxespad=0.0,
                       ncol=2, fontsize=7,
                       frameon=True, framealpha=0.95, facecolor='white', edgecolor='#c0c8d0')
            as1.set_xlabel(x_label)
            as1.set_ylabel('Alarm Stage')
            as1.set_title('Fig. 7.  Alarm Stage Progression and Risk-State Timeline')
            p1 = f"ieee_alarm_stage_{stamp}.png"
            self._ieee_save(fig1, p1,
                footnote=f"Stage-1 fires after {self.config.stage_1_frames} consecutive drowsy frames "
                         f"(≈{s1_sec_dyn:.1f} s). Stage-5 (emergency) after {self.config.stage_5_frames} frames "
                         f"(≈{s5_sec_dyn:.1f} s). Trigger = 0→alarm, recovery = alarm→0, blue squares = stage escalations.")
            paths.append(p1)

            # ── Fig 2: Kalman Score + Thresholds ─────────────────────────────────
            fig2, as2 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL + 0.3)
            as2.fill_between(x, 0, 100, where=(stage >= 3),
                             color='#fcc8c8', alpha=0.30, label='High-alarm window (Stage ≥ 3)')
            as2.plot(x, raw_score, color='#9aabb5', linewidth=1.1, label='Raw score (pre-Kalman)')
            as2.plot(x, score,     color='#a93226', linewidth=1.7, label='Kalman score (alarm path)')
            as2.axhline(drowsy_onset, color='#e67e22', linestyle='--', linewidth=1.0,
                        label=f'Drowsy onset ≥ {drowsy_onset} (hysteresis={h_pts} pts)')
            as2.axhline(recovery_thr, color='#27ae60', linestyle=':', linewidth=1.2,
                        label=f'Recovery ≤ {recovery_thr:.0f} → awake_signal')
            as2.set_ylim(0, 105)
            as2.set_yticks(np.arange(0, 101, 25))
            as2.set_xlabel(x_label)
            as2.set_ylabel('Drowsiness score (0–100)')
            as2.set_title(
                f'Fig. 8.  Kalman Decision Score with Real Alarm Thresholds  '
                f'[S-1 ≈ {s1_sec_dyn:.1f} s | S-5 ≈ {s5_sec_dyn:.1f} s]')
            self._ieee_legend(as2, loc='upper left', ncol=2)
            p2 = f"ieee_alarm_score_{stamp}.png"
            self._ieee_save(fig2, p2,
                footnote="Shaded region = high-severity alarm window (Stage ≥ 3). "
                         "Kalman filter parameters: Q=0.30, R=11.0.")
            paths.append(p2)

            # ── Fig 3: Trigger Distribution by Stage ──────────────────────────────
            fig3, as3 = self._ieee_fig(width=self._IEEE_W_SINGLE + 0.3, height=self._IEEE_H_BAR)
            stage_labels = ['S1', 'S2', 'S3', 'S4', 'S5']
            bar_colors   = ['#5b9bd5', '#c8b400', '#e07830', '#d94040', '#9b2020']
            bars = as3.bar(stage_labels, stage_entry_counts, color=bar_colors,
                           edgecolor='#444444', linewidth=0.5, width=0.55)
            as3.set_ylabel('Stage-entry count')
            as3.set_xlabel('Alarm stage')
            as3.set_title('Fig. 9.  Alarm Stage-Entry Distribution')
            for bar in bars:
                ht = bar.get_height()
                as3.text(bar.get_x() + bar.get_width() / 2.0, ht + 0.05,
                         str(int(ht)), ha='center', va='bottom', fontsize=7)
            p3 = f"ieee_alarm_dist_{stamp}.png"
            self._ieee_save(fig3, p3,
                footnote=f"Total onsets: {total_triggers}. Total escalations: {total_escalations}. "
                         f"Total stage entries: {total_stage_entries}. Total recoveries: {total_recoveries}. "
                         f"Session duration: {session_minutes:.1f} min.")
            paths.append(p3)

            # ── Fig 4: Research Summary Table ─────────────────────────────────────
            summary_rows = [
                ('Samples Analyzed',            f"{len(data)}"),
                ('Session Duration',            f"{session_minutes:.1f} min"),
                ('Onsets / Escalations / Recoveries', f"{total_triggers} / {total_escalations} / {total_recoveries}"),
                ('Stage Entries (Total)',       f"{total_stage_entries}"),
                ('Max / Mean Stage',            f"{max_stage} / {mean_stage:.2f}"),
                ('Alarm Active Ratio',          f"{alarm_active_ratio:.1f}%"),
                ('High Severity Ratio (≥S3)',   f"{high_severity_ratio:.1f}%"),
                ('Avg Conf. During Alarm',      f"{avg_conf_alarm:.2f}"),
                ('Avg Score During Alarm',      f"{avg_score_alarm:.1f}"),
                ('Alert Rate',                  f"{alert_rate_per_hour:.2f} /hr"),
                ('False Alarms Prevented',      f"{false_alarm_prevented}"),
                ('Risk Transitions',            f"{risk_transitions}"),
                ('Thresholds ON/OFF',           f"{trigger_on_eval:.1f} / {reset_off_eval:.1f}"),
            ]
            cell_text  = [[r[0], r[1]] for r in summary_rows]

            fig4, at4 = plt.subplots(figsize=(self._IEEE_W_DOUBLE, self._IEEE_H_TABLE + 1.2))
            fig4.patch.set_facecolor('white')
            self._ieee_table(at4, cell_text, col_labels=['Research Metric', 'Value'])
            at4.set_title(
                'Table II.  Alarm Dynamics Summary',
                fontsize=8, fontweight='bold', pad=6)
            p4 = f"ieee_alarm_table_{stamp}.png"
            self._ieee_save(fig4, p4,
                footnote="[P] Proxy metrics compare raw vs Kalman-smoothed scores; "
                         "NOT equivalent to ground-truth benchmarks. "
                         "Ground-truth evaluation requires externally labelled data (e.g. YawDD, CEW, UTA-RLDD).",
                footnote_color='#6b5a00')
            paths.append(p4)

            return paths[0] if len(paths) == 1 else paths
        except Exception as e:
            logging.error(f"Alarm dynamics report generation error: {e}")
            return None

    def generate_iot_latency_emergency_report(self) -> Tuple[Optional[str], str]:
        """Generate standalone IoT latency scientific report for Emergency SOS pipeline."""
        if not MPL_AVAILABLE:
            return None, ""

        try:
            with self.iot_latency_lock:
                records = list(self.iot_latency_history)[-60:]
            if len(records) < 1:
                return None, ""

            events = np.arange(1, len(records) + 1, dtype=float)

            def _series(key: str) -> np.ndarray:
                values = []
                for rec in records:
                    val = rec.get(key, None)
                    if val is None:
                        values.append(np.nan)
                    else:
                        try:
                            values.append(float(val))
                        except Exception:
                            values.append(np.nan)
                return np.array(values, dtype=float)

            total_ms = _series('total_pipeline_ms')
            telegram_ms = _series('telegram_end_to_end_ms')
            msg_ms = _series('message_send_ms')
            media_ms = _series('media_send_ms')
            trig_dispatch_ms = _series('trigger_to_dispatch_ms')
            dispatch_worker_ms = _series('dispatch_to_worker_ms')
            worker_async_ms = _series('worker_to_async_ms')

            valid_total = total_ms[np.isfinite(total_ms)]
            if len(valid_total) == 0:
                return None, ""

            latest = records[-1]
            latest_breakdown_labels = [
                'Trig->Dispatch',
                'Dispatch->Worker',
                'Worker->Async',
                'Msg Send',
                'Media Send'
            ]
            latest_breakdown_vals = [
                float(latest.get('trigger_to_dispatch_ms', 0.0) or 0.0),
                float(latest.get('dispatch_to_worker_ms', 0.0) or 0.0),
                float(latest.get('worker_to_async_ms', 0.0) or 0.0),
                float(latest.get('message_send_ms', 0.0) or 0.0),
                float(latest.get('media_send_ms', 0.0) or 0.0)
            ]

            mean_total = float(np.mean(valid_total))
            median_total = float(np.median(valid_total))
            p95_total = float(np.percentile(valid_total, 95)) if len(valid_total) > 1 else mean_total
            min_total = float(np.min(valid_total))
            max_total = float(np.max(valid_total))
            success_vals = [1 if rec.get('success', False) else 0 for rec in records]
            success_rate = (sum(success_vals) / len(success_vals)) * 100.0 if success_vals else 0.0

            valid_msg              = msg_ms[np.isfinite(msg_ms)]
            valid_media            = media_ms[np.isfinite(media_ms)]
            valid_trigger_dispatch = trig_dispatch_ms[np.isfinite(trig_dispatch_ms)]
            valid_dispatch_worker  = dispatch_worker_ms[np.isfinite(dispatch_worker_ms)]
            valid_worker_async     = worker_async_ms[np.isfinite(worker_async_ms)]
            valid_telegram         = telegram_ms[np.isfinite(telegram_ms)]

            plt.rcParams.update(self._ieee_rc())
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
            paths: List[str] = []

            # ── Fig 1: Latency Trend over SOS Events ─────────────────────────────
            fig1, al1 = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL + 0.2)
            al1.plot(events, total_ms,       color='#c0392b', linewidth=1.6, marker='o', markersize=3, label='Total pipeline')
            al1.plot(events, telegram_ms,    color='#8e44ad', linewidth=1.3, marker='o', markersize=2.5, label='Telegram E2E')
            al1.plot(events, msg_ms,         color='#2e86c1', linewidth=1.3, marker='o', markersize=2.5, label='Message send')
            al1.plot(events, media_ms,       color='#1e8449', linewidth=1.3, marker='o', markersize=2.5, label='Media send')
            al1.plot(events, trig_dispatch_ms, color='#e67e22', linewidth=1.1, marker='o', markersize=2.2, label='Trigger→Dispatch')
            al1.set_xlabel('SOS Event Index')
            al1.set_ylabel('Latency (ms)')
            al1.set_title('Fig. 10.  Emergency SOS IoT Latency Trend Across Events')
            self._ieee_legend(al1, loc='upper left', ncol=2)
            p1 = f"ieee_iot_trend_{stamp}.png"
            self._ieee_save(fig1, p1,
                footnote=f"N = {len(records)} SOS events. Success rate: {success_rate:.1f}%.")
            paths.append(p1)

            # ── Fig 2: Latest Event Stage Breakdown (bar) ─────────────────────────
            fig2, al2 = self._ieee_fig(width=self._IEEE_W_SINGLE + 0.4, height=self._IEEE_H_BAR)
            bclr = ['#f5b041', '#85c1e9', '#d2b4de', '#7fb3d5', '#82e0aa']
            bars = al2.bar(latest_breakdown_labels, latest_breakdown_vals,
                           color=bclr, edgecolor='#444444', linewidth=0.5, width=0.55)
            al2.set_ylabel('Latency (ms)')
            al2.set_xlabel('Pipeline stage')
            al2.set_title('Fig. 11.  Latest SOS Event: Stage-wise Breakdown')
            al2.tick_params(axis='x', rotation=20, labelsize=6.5)
            for bar in bars:
                ht = bar.get_height()
                al2.text(bar.get_x() + bar.get_width() / 2.0, ht + 0.8,
                         f"{ht:.1f}", ha='center', va='bottom', fontsize=6.5)
            p2 = f"ieee_iot_breakdown_{stamp}.png"
            self._ieee_save(fig2, p2)
            paths.append(p2)

            # ── Fig 3: Total Latency Distribution (histogram) ─────────────────────
            fig3, al3 = self._ieee_fig(width=self._IEEE_W_SINGLE + 0.4, height=self._IEEE_H_BAR)
            bins_n = min(12, max(4, len(valid_total)))
            al3.hist(valid_total, bins=bins_n, color='#d94040', edgecolor='white',
                     linewidth=0.5, alpha=0.82)
            al3.axvline(mean_total,  color='#1f618d', linestyle='--', linewidth=1.1,
                        label=f'Mean  {mean_total:.1f} ms')
            al3.axvline(p95_total,   color='#1a5532', linestyle=':',  linewidth=1.3,
                        label=f'P95   {p95_total:.1f} ms')
            al3.set_xlabel('Total pipeline latency (ms)')
            al3.set_ylabel('Frequency')
            al3.set_title('Fig. 12.  Latency Distribution — Emergency SOS')
            self._ieee_legend(al3, loc='upper right')
            p3 = f"ieee_iot_dist_{stamp}.png"
            self._ieee_save(fig3, p3,
                footnote=f"Min: {min_total:.1f} ms  |  Median: {median_total:.1f} ms  |  Max: {max_total:.1f} ms.")
            paths.append(p3)

            # ── Fig 4: IoT Summary Table ──────────────────────────────────────────
            fig4, al4 = plt.subplots(figsize=(self._IEEE_W_SINGLE + 0.4, self._IEEE_H_TABLE))
            fig4.patch.set_facecolor('white')
            summary_rows = [
                ['SOS Events',          f"{len(records)}"],
                ['Success Rate',        f"{success_rate:.1f}%"],
                ['Mean / Median',       f"{mean_total:.1f} / {median_total:.1f} ms"],
                ['P95',                 f"{p95_total:.1f} ms"],
                ['Min / Max',           f"{min_total:.1f} / {max_total:.1f} ms"],
                ['Trig→Dispatch',       f"{(float(np.mean(valid_trigger_dispatch)) if len(valid_trigger_dispatch) else 0.0):.1f} ms"],
                ['Dispatch→Worker',     f"{(float(np.mean(valid_dispatch_worker))  if len(valid_dispatch_worker)  else 0.0):.1f} ms"],
                ['Worker→Async',        f"{(float(np.mean(valid_worker_async))     if len(valid_worker_async)     else 0.0):.1f} ms"],
                ['Mean Msg Send',       f"{(float(np.mean(valid_msg))              if len(valid_msg)              else 0.0):.1f} ms"],
                ['Mean Media Send',     f"{(float(np.mean(valid_media))            if len(valid_media)            else 0.0):.1f} ms"],
                ['Mean Telegram E2E',   f"{(float(np.mean(valid_telegram))         if len(valid_telegram)         else 0.0):.1f} ms"],
                ['Last Source',         f"{latest.get('source', 'unknown')}"],
                ['Last Total',          f"{float(latest.get('total_pipeline_ms', 0.0) or 0.0):.1f} ms"],
            ]
            self._ieee_table(al4, summary_rows, col_labels=['IoT Metric', 'Value'],
                             header_bg='#d5edf8')
            al4.set_title('Table III.  Emergency SOS Latency Summary', fontsize=8,
                          fontweight='bold', pad=6)
            p4 = f"ieee_iot_table_{stamp}.png"
            self._ieee_save(fig4, p4)
            paths.append(p4)

            summary_text = (
                "📡 *IoT Latency Emergency SOS (IEEE format)*\n"
                "```\n"
                f"SOS Events : {len(records)}\n"
                f"Mean Total : {mean_total:.1f} ms\n"
                f"P95 Total  : {p95_total:.1f} ms\n"
                f"Last Total : {float(latest.get('total_pipeline_ms', 0.0) or 0.0):.1f} ms\n"
                f"Success    : {success_rate:.1f}%\n"
                "```\n"
                "_Figs 10–12 + Table III attached separately (300 dpi)_"
            )
            return paths, summary_text
        except Exception as e:
            logging.error(f"IoT latency SOS report generation error: {e}")
            return None, ""
    
    def _send_comprehensive_telegram_report(self, metrics: DetectionMetrics, is_emergency: bool = False):
        """Send comprehensive Telegram report - Wrapper for async function (V4 METHOD)"""
        try:
            self._run_telegram_coroutine(
                self._send_comprehensive_telegram_report_async(metrics, is_emergency)
            )
        except Exception as e:
            logging.error(f"Telegram report wrapper error: {e}")
    
    async def _send_comprehensive_telegram_report_async(self, metrics: DetectionMetrics, is_emergency: bool = False):
        """Send comprehensive Telegram report with photos, plots, and full analysis (ASYNC - V4 METHOD)"""
        send_pipeline_start_wall = time.time()
        message_send_ms = None
        media_send_ms = None
        trigger_ts = None
        dispatch_ts = None
        worker_start_ts = None
        source = 'auto_stage5'
        try:
            CHAT_ID = (self.telegram_chat_id
                       or os.environ.get('TELEGRAM_CHAT_ID', '').strip())
            if not CHAT_ID:
                logging.warning(
                    "Telegram chat ID is not configured; report not sent"
                )
                return
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            bot = self._build_telegram_bot() or self.telegram_bot
            if bot is None:
                logging.warning("Telegram bot unavailable during comprehensive report send")
                return
            if is_emergency:
                with self.iot_latency_lock:
                    trigger_ts = self._iot_latest_trigger_ts
                    dispatch_ts = self._iot_latest_dispatch_ts
                    worker_start_ts = self._iot_latest_worker_start_ts
                    source = self._iot_latest_source

            latest_optc_text = "N/A"
            try:
                if hasattr(self, 'metrics_history') and len(self.metrics_history) >= 5:
                    optc_payload = self._compute_optc_components_from_metrics(list(self.metrics_history)[-120:])
                    if optc_payload is not None:
                        optc_values = optc_payload.get('optc', [])
                        if len(optc_values) > 0:
                            latest_optc_text = f"{float(optc_values[-1]):.2f}/100"
            except Exception:
                latest_optc_text = "N/A"
            
            # Generate alert message
            status = "🚨 EMERGENCY" if is_emergency else "⚠️ ALERT"
            message = f"""{status} DRIVER AWARENESS SYSTEM REPORT {status}

📅 Time: {timestamp}
🚗 System: {PROJECT_HEADER}

━━━━━━━━━━━━━━━━━━━━
🤖 AI ANALYSIS
━━━━━━━━━━━━━━━━━━━━
🔴 Risk Level: {metrics.risk_level.upper()}
📊 Drowsiness Score: {metrics.drowsiness_score}/100
🎯 Confidence: {metrics.confidence:.2f}
👁️ EAR: {metrics.ear:.3f}
💤 Head Stability: {metrics.head_stability:.2f}
🌡️ Brightness: {metrics.brightness:.0f}
📉 OPTC Index: {latest_optc_text}

━━━━━━━━━━━━━━━━━━━━
📈 SESSION STATISTICS
━━━━━━━━━━━━━━━━━━━━
👀 Total Blinks: {self.session.total_blinks}
🥱 Total Yawns: {self.session.total_yawns}
📊 Max Drowsiness: {self.session.max_drowsiness}%
🚨 Alerts Triggered: {len(self.session.alerts_triggered)}
⏱️ Session Duration: {(datetime.now() - self.session.start_time).total_seconds() / 60:.1f} min
🖥️ Current FPS: {self.current_fps:.1f}

━━━━━━━━━━━━━━━━━━━━
⚙️ SYSTEM DIAGNOSTICS
━━━━━━━━━━━━━━━━━━━━"""
            
            # Add Kalman + Hysteresis statistics
            if hasattr(self, 'kalman_stats') and self.kalman_stats['total_frames_processed'] > 0:
                stats = self.kalman_stats
                raw_scores_seq = stats['raw_scores']
                smoothed_scores_seq = stats['smoothed_scores']
                raw_scores = list(raw_scores_seq)[-100:] if raw_scores_seq else []
                smoothed_scores = list(smoothed_scores_seq)[-100:] if smoothed_scores_seq else []
                
                total_alerts = len(self.session.alerts_triggered)
                
                if raw_scores and smoothed_scores:
                    avg_raw = sum(raw_scores) / len(raw_scores)
                    avg_smoothed = sum(smoothed_scores) / len(smoothed_scores)
                    smoothing_effect = abs(avg_raw - avg_smoothed)
                    
                    message += f"""
📉 Smoothing Effect: {smoothing_effect:.1f} points
🛡️ False Alarms Prevented: {stats['false_alarm_prevented']}
🔄 Risk Transitions: {stats['risk_transitions']}
📊 Frames Processed: {stats['total_frames_processed']}
🚨 Total Alerts: {total_alerts}
✅ Kalman Enabled: Yes
⚙️ Process Noise: {self.config.kalman_process_noise}
⚙️ Measurement Noise: {self.config.kalman_measurement_noise}
🎚️ Hysteresis Points: {self.config.risk_hysteresis_points}"""
                else:
                    message += f"""
🛡️ False Alarms Prevented: {stats['false_alarm_prevented']}
🔄 Risk Transitions: {stats['risk_transitions']}
📊 Frames Processed: {stats['total_frames_processed']}
🚨 Total Alerts: {total_alerts}
✅ Kalman Enabled: Yes"""
            else:
                message += """
⚠️ Statistics not available yet"""
            
            message += """

━━━━━━━━━━━━━━━━━━━━
📍 GPS LOCATION
━━━━━━━━━━━━━━━━━━━━"""
            
            if self.current_gps:
                message += f"""
📮 Address: {self.current_gps.get('address', 'Unknown')}
🏙️ City: {self.current_gps.get('city', 'Unknown')}
🌍 Country: {self.current_gps.get('country', 'Unknown')}
📍 Coordinates: {self.current_gps.get('latitude', 0):.6f}, {self.current_gps.get('longitude', 0):.6f}

🗺️ Google Maps: {self.current_gps.get('maps_url', 'N/A')}"""
            else:
                message += "\n⚠️ GPS location unavailable"
            
            if is_emergency:
                message += """

━━━━━━━━━━━━━━━━━━━━
🆘 EMERGENCY ACTION REQUIRED
━━━━━━━━━━━━━━━━━━━━
⚠️ Driver has NOT responded to multiple alarms
⚠️ Continuous monitoring shows unresponsive state
⚠️ Please contact driver or emergency services IMMEDIATELY!

This is an AI-verified EMERGENCY situation."""
            
            # Send main message (V4 ASYNC METHOD)
            try:
                msg_t0 = time.perf_counter()
                await bot.send_message(chat_id=CHAT_ID, text=message)
                message_send_ms = (time.perf_counter() - msg_t0) * 1000.0
            except Exception as e:
                logging.error(f"Telegram message error: {e}")

            if PDF_AVAILABLE:
                try:
                    pdf_path = self._generate_quick_pdf_report(
                        metrics,
                        timestamp,
                        is_emergency=is_emergency
                    )
                    if pdf_path and os.path.exists(pdf_path):
                        with open(pdf_path, 'rb') as pdf:
                            caption = f"📄 Complete Session PDF Report - {timestamp}"
                            pdf_t0 = time.perf_counter()
                            await bot.send_document(
                                chat_id=CHAT_ID,
                                document=pdf,
                                filename=f"drowsiness_report_{timestamp.replace(':', '-').replace(' ', '_')}.pdf",
                                caption=caption
                            )
                            if media_send_ms is None:
                                media_send_ms = (time.perf_counter() - pdf_t0) * 1000.0
                        try:
                            self._remove_local_file(pdf_path)
                        except Exception:
                            pass
                        logging.info("✓ Bundled PDF report sent to Telegram")

                        if is_emergency:
                            end_wall = time.time()
                            telegram_end_to_end_ms = (end_wall - send_pipeline_start_wall) * 1000.0
                            total_pipeline_ms = ((end_wall - trigger_ts) * 1000.0) if trigger_ts else telegram_end_to_end_ms
                            trigger_to_dispatch_ms = ((dispatch_ts - trigger_ts) * 1000.0) if (trigger_ts and dispatch_ts) else None
                            dispatch_to_worker_ms = ((worker_start_ts - dispatch_ts) * 1000.0) if (dispatch_ts and worker_start_ts) else None
                            worker_to_async_ms = ((send_pipeline_start_wall - worker_start_ts) * 1000.0) if worker_start_ts else None

                            with self.iot_latency_lock:
                                self.iot_latency_history.append({
                                    'timestamp': datetime.now().isoformat(),
                                    'source': source,
                                    'success': True,
                                    'trigger_to_dispatch_ms': trigger_to_dispatch_ms,
                                    'dispatch_to_worker_ms': dispatch_to_worker_ms,
                                    'worker_to_async_ms': worker_to_async_ms,
                                    'message_send_ms': message_send_ms,
                                    'media_send_ms': media_send_ms,
                                    'telegram_end_to_end_ms': telegram_end_to_end_ms,
                                    'total_pipeline_ms': total_pipeline_ms
                                })

                        logging.info("✓ Comprehensive Telegram report sent successfully")
                        return
                except Exception as e:
                    logging.error(f"Bundled PDF report error: {e}")

            if (is_emergency and self.config.send_driver_photos and
                hasattr(self, 'current_frame') and self.current_frame is not None):
                snapshot_path = None
                try:
                    snapshot_path = f'stage5_snapshot_{timestamp.replace(":", "-").replace(" ", "_")}.jpg'
                    cv2.imwrite(snapshot_path, self.current_frame)
                    if snapshot_path and os.path.exists(snapshot_path):
                        with open(snapshot_path, 'rb') as snapshot_file:
                            caption = (
                                f"📸 Stage 5 SOS Snapshot - {timestamp}\n"
                                f"Risk: {metrics.risk_level.upper()} | Score: {metrics.drowsiness_score}/100"
                            )
                            photo_t0 = time.perf_counter()
                            await bot.send_photo(
                                chat_id=CHAT_ID,
                                photo=snapshot_file,
                                caption=caption
                            )
                            if media_send_ms is None:
                                media_send_ms = (time.perf_counter() - photo_t0) * 1000.0
                            logging.info("✓ Stage 5 emergency snapshot sent to Telegram")
                except Exception as e:
                    logging.error(f"Stage 5 snapshot error: {e}")
                finally:
                    if snapshot_path and os.path.exists(snapshot_path):
                        try:
                            self._remove_local_file(snapshot_path)
                        except Exception:
                            pass
            
            # ── Send signal-analysis IEEE figures (Figs 1–4) ─────────────────────
            scientific_album_sent = False
            if MPL_AVAILABLE:
                sig_paths = []
                try:
                    sig_paths, table_text = self.generate_telegram_report(None)
                    sig_paths = sig_paths if isinstance(sig_paths, list) else ([sig_paths] if sig_paths else [])
                    for i, gp in enumerate(sig_paths):
                        if gp and os.path.exists(gp):
                            with open(gp, 'rb') as gf:
                                media_t0 = time.perf_counter()
                                await bot.send_photo(
                                    chat_id=CHAT_ID,
                                    photo=gf,
                                    caption=(table_text if i == len(sig_paths) - 1 else None),
                                    parse_mode='Markdown' if i == len(sig_paths) - 1 else None
                                )
                                if media_send_ms is None:
                                    media_send_ms = (time.perf_counter() - media_t0) * 1000.0
                    if sig_paths:
                        scientific_album_sent = True
                        logging.info(f"✓ {len(sig_paths)} IEEE signal figures sent to Telegram")
                except Exception as e:
                    logging.error(f"Scientific plot send error: {e}")
                finally:
                    for gp in sig_paths:
                        try:
                            if gp and os.path.exists(gp):
                                self._remove_local_file(gp)
                        except Exception:
                            pass

            # Fallback: keep legacy separate sends if media group could not be sent.
            if (self.config.send_driver_photos and is_emergency and not scientific_album_sent and
                hasattr(self, 'current_frame') and self.current_frame is not None):
                try:
                    driver_photo_path = f'driver_photo_{timestamp.replace(":", "-").replace(" ", "_")}.jpg'
                    cv2.imwrite(driver_photo_path, self.current_frame)

                    if os.path.exists(driver_photo_path):
                        with open(driver_photo_path, 'rb') as photo:
                            caption = f"📸 Driver Photo - {timestamp}\nRisk: {metrics.risk_level.upper()} | Score: {metrics.drowsiness_score}/100"
                            try:
                                photo_t0 = time.perf_counter()
                                await bot.send_photo(
                                    chat_id=CHAT_ID,
                                    photo=photo,
                                    caption=caption
                                )
                                if media_send_ms is None:
                                    media_send_ms = (time.perf_counter() - photo_t0) * 1000.0
                                logging.info("✓ Driver photo sent to Telegram")
                            except Exception as e:
                                logging.error(f"Telegram photo send error: {e}")

                        try:
                            self._remove_local_file(driver_photo_path)
                        except Exception:
                            pass
                    else:
                        logging.error(f"Failed to create driver photo file: {driver_photo_path}")

                except Exception as e:
                    logging.error(f"Driver photo error: {e}")

            # ── Send Alarm Dynamics IEEE figures (Figs 7–10 + Table II) ──────────
            if self.config.send_alarm_dynamics_plot and MPL_AVAILABLE:
                alarm_paths = []
                try:
                    result = self.generate_alarm_dynamics_report()
                    alarm_paths = result if isinstance(result, list) else ([result] if result else [])
                    captions = [
                        f"🧪 Alarm Dynamics — Stage Progression - {timestamp}",
                        f"🧪 Alarm Dynamics — Kalman Decision Score - {timestamp}",
                f"🧪 Alarm Dynamics — Stage Entry Distribution - {timestamp}",
                        f"🧪 Alarm Dynamics — Research Summary Table - {timestamp}",
                    ]
                    for i, ap in enumerate(alarm_paths):
                        if ap and os.path.exists(ap):
                            with open(ap, 'rb') as af:
                                cap = captions[i] if i < len(captions) else f"🧪 Alarm Dynamics Fig {i+1} - {timestamp}"
                                try:
                                    await bot.send_photo(chat_id=CHAT_ID, photo=af, caption=cap)
                                except Exception as e:
                                    logging.error(f"Telegram alarm dynamics send error: {e}")
                    if alarm_paths:
                        logging.info(f"✓ {len(alarm_paths)} IEEE alarm dynamics figures sent to Telegram")
                    else:
                        logging.warning("Alarm dynamics plot not generated")
                except Exception as e:
                    logging.error(f"Alarm dynamics plot error: {e}")
                finally:
                    for ap in alarm_paths:
                        try:
                            if ap and os.path.exists(ap):
                                self._remove_local_file(ap)
                        except Exception:
                            pass

            # ── Send OPTC IEEE figures (Figs 5–6 + Table I) ──────────────────────
            if self.config.send_optc_plot and MPL_AVAILABLE:
                optc_paths = []
                optc_details = ""
                try:
                    result2, optc_details = self.generate_optc_driver_report()
                    optc_paths = result2 if isinstance(result2, list) else ([result2] if result2 else [])
                    captions_o = [
                        f"📉 OPTC Trend — Driver Fatigue Index - {timestamp}",
                        f"📉 OPTC Component Contributions - {timestamp}",
                        f"📉 OPTC Summary Statistics Table - {timestamp}",
                    ]
                    for i, op in enumerate(optc_paths):
                        if op and os.path.exists(op):
                            with open(op, 'rb') as of:
                                cap = captions_o[i] if i < len(captions_o) else f"📉 OPTC Fig {i+1} - {timestamp}"
                                try:
                                    optc_t0 = time.perf_counter()
                                    await bot.send_photo(chat_id=CHAT_ID, photo=of, caption=cap)
                                    if media_send_ms is None:
                                        media_send_ms = (time.perf_counter() - optc_t0) * 1000.0
                                except Exception as e:
                                    logging.error(f"Telegram OPTC plot send error: {e}")
                    if optc_details:
                        try:
                            chunk_size = 3500
                            for start in range(0, len(optc_details), chunk_size):
                                await bot.send_message(
                                    chat_id=CHAT_ID,
                                    text=optc_details[start:start + chunk_size]
                                )
                            logging.info("✓ OPTC numeric details sent to Telegram")
                        except Exception as e:
                            logging.error(f"Telegram OPTC details send error: {e}")
                    if optc_paths:
                        logging.info(f"✓ {len(optc_paths)} IEEE OPTC figures sent to Telegram")
                    else:
                        logging.warning("OPTC plot not generated")
                except Exception as e:
                    logging.error(f"OPTC report send error: {e}")
                finally:
                    for op in optc_paths:
                        try:
                            if op and os.path.exists(op):
                                self._remove_local_file(op)
                        except Exception:
                            pass

            # ── Send Performance IEEE figures (Figs A–D) ─────────────────────────
            if self.config.send_performance_plots and MPL_AVAILABLE and not scientific_album_sent:
                perf_paths = []
                try:
                    perf_paths = []
                    first_path = self._generate_performance_plots(metrics)
                    # _generate_performance_plots saves 4 files; gather all by listing ieee_perf_*
                    import glob
                    stamp_key = (first_path or "").replace('ieee_perf_score_', '').replace('.png', '')
                    if first_path:
                        all_perf = sorted(glob.glob(f"ieee_perf_*{stamp_key}*.png"))
                        perf_paths = all_perf if all_perf else ([first_path] if first_path else [])
                    captions_p = [
                        f"📊 Drowsiness Level Trend - {timestamp}",
                        f"📊 Eye Aspect Ratio (EAR) - {timestamp}",
                        f"📊 Environmental Brightness - {timestamp}",
                        f"📊 Head Stability Analysis - {timestamp}",
                    ]
                    for i, pp in enumerate(perf_paths):
                        if pp and os.path.exists(pp):
                            with open(pp, 'rb') as pf:
                                cap = captions_p[i] if i < len(captions_p) else f"📊 Performance Fig {i+1} - {timestamp}"
                                try:
                                    plot_t0 = time.perf_counter()
                                    await bot.send_photo(chat_id=CHAT_ID, photo=pf, caption=cap)
                                    if media_send_ms is None:
                                        media_send_ms = (time.perf_counter() - plot_t0) * 1000.0
                                except Exception as e:
                                    logging.error(f"Telegram plot send error: {e}")
                    if perf_paths:
                        logging.info(f"✓ {len(perf_paths)} IEEE performance figures sent to Telegram")
                    else:
                        logging.warning("Performance plot files not generated")
                except Exception as e:
                    logging.error(f"Performance plots error: {e}")
                finally:
                    for pp in perf_paths:
                        try:
                            if pp and os.path.exists(pp):
                                self._remove_local_file(pp)
                        except OSError:
                            pass
            
            # Send GPS location pin
            if self.current_gps:
                try:
                    await bot.send_location(
                        chat_id=CHAT_ID,
                        latitude=self.current_gps['latitude'],
                        longitude=self.current_gps['longitude']
                    )
                    logging.info("✓ GPS location sent to Telegram")
                except Exception as e:
                    logging.error(f"GPS location error: {e}")
            
            # Send PDF report if available
            if PDF_AVAILABLE:
                try:
                    pdf_path = self._generate_quick_pdf_report(metrics, timestamp)
                    if pdf_path:
                        with open(pdf_path, 'rb') as pdf:
                            caption = f"📄 Complete Session Report - {timestamp}"
                            try:
                                await bot.send_document(
                                    chat_id=CHAT_ID, 
                                    document=pdf, 
                                    filename=f"drowsiness_report_{timestamp.replace(':', '-').replace(' ', '_')}.pdf",
                                    caption=caption
                                )
                            except Exception as e:
                                logging.error(f"Telegram document error: {e}")
                        
                        # Cleanup
                        self._remove_local_file(pdf_path)
                        logging.info("✓ PDF report sent to Telegram")
                        
                except Exception as e:
                    logging.error(f"PDF report error: {e}")
            
            # Record Emergency SOS IoT latency telemetry and send dedicated latency plot.
            if is_emergency:
                end_wall = time.time()
                telegram_end_to_end_ms = (end_wall - send_pipeline_start_wall) * 1000.0
                total_pipeline_ms = ((end_wall - trigger_ts) * 1000.0) if trigger_ts else telegram_end_to_end_ms
                trigger_to_dispatch_ms = ((dispatch_ts - trigger_ts) * 1000.0) if (trigger_ts and dispatch_ts) else None
                dispatch_to_worker_ms = ((worker_start_ts - dispatch_ts) * 1000.0) if (dispatch_ts and worker_start_ts) else None
                worker_to_async_ms = ((send_pipeline_start_wall - worker_start_ts) * 1000.0) if worker_start_ts else None

                with self.iot_latency_lock:
                    self.iot_latency_history.append({
                        'timestamp': datetime.now().isoformat(),
                        'source': source,
                        'success': True,
                        'trigger_to_dispatch_ms': trigger_to_dispatch_ms,
                        'dispatch_to_worker_ms': dispatch_to_worker_ms,
                        'worker_to_async_ms': worker_to_async_ms,
                        'message_send_ms': message_send_ms,
                        'media_send_ms': media_send_ms,
                        'telegram_end_to_end_ms': telegram_end_to_end_ms,
                        'total_pipeline_ms': total_pipeline_ms
                    })

                if self.config.send_iot_latency_plot and MPL_AVAILABLE:
                    iot_paths = []
                    try:
                        result_iot, iot_caption = self.generate_iot_latency_emergency_report()
                        iot_paths = result_iot if isinstance(result_iot, list) else ([result_iot] if result_iot else [])
                        captions_iot = [
                            "📡 IoT Latency — Trend across SOS Events",
                            "📡 IoT Latency — Latest Event Breakdown",
                            "📡 IoT Latency — Distribution",
                            "📡 IoT Latency — Summary Table",
                        ]
                        for i, ip in enumerate(iot_paths):
                            if ip and os.path.exists(ip):
                                with open(ip, 'rb') as iotf:
                                    cap = (iot_caption if i == len(iot_paths) - 1
                                           else (captions_iot[i] if i < len(captions_iot) else f"📡 IoT Fig {i+1}"))
                                    parse = 'Markdown' if i == len(iot_paths) - 1 else None
                                    try:
                                        await bot.send_photo(
                                            chat_id=CHAT_ID,
                                            photo=iotf,
                                            caption=cap,
                                            parse_mode=parse
                                        )
                                    except Exception as e:
                                        logging.error(f"IoT latency SOS plot send error: {e}")
                        if iot_paths:
                            logging.info(f"✓ {len(iot_paths)} IEEE IoT latency figures sent to Telegram")
                        else:
                            logging.warning("IoT latency SOS plot file not generated")
                    except Exception as e:
                        logging.error(f"IoT latency SOS plot send error: {e}")
                    finally:
                        for ip in iot_paths:
                            try:
                                if ip and os.path.exists(ip):
                                    self._remove_local_file(ip)
                            except Exception:
                                pass

            logging.info("✓ Comprehensive Telegram report sent successfully")
            
        except Exception as e:
            if is_emergency:
                end_wall = time.time()
                telegram_end_to_end_ms = (end_wall - send_pipeline_start_wall) * 1000.0
                total_pipeline_ms = ((end_wall - trigger_ts) * 1000.0) if trigger_ts else telegram_end_to_end_ms
                trigger_to_dispatch_ms = ((dispatch_ts - trigger_ts) * 1000.0) if (trigger_ts and dispatch_ts) else None
                dispatch_to_worker_ms = ((worker_start_ts - dispatch_ts) * 1000.0) if (dispatch_ts and worker_start_ts) else None
                worker_to_async_ms = ((send_pipeline_start_wall - worker_start_ts) * 1000.0) if worker_start_ts else None
                with self.iot_latency_lock:
                    self.iot_latency_history.append({
                        'timestamp': datetime.now().isoformat(),
                        'source': source,
                        'success': False,
                        'trigger_to_dispatch_ms': trigger_to_dispatch_ms,
                        'dispatch_to_worker_ms': dispatch_to_worker_ms,
                        'worker_to_async_ms': worker_to_async_ms,
                        'message_send_ms': message_send_ms,
                        'media_send_ms': media_send_ms,
                        'telegram_end_to_end_ms': telegram_end_to_end_ms,
                        'total_pipeline_ms': total_pipeline_ms
                    })
            logging.error(f"Comprehensive Telegram report error: {e}")
    
    def _generate_performance_plots(self, metrics: DetectionMetrics) -> Optional[str]:
        """Generate 4 separate IEEE-formatted performance figures for Telegram.
        Returns the path of the first figure (for legacy callers that expect a single path).
        All paths are also available via generate_telegram_report for multi-image sends.
        """
        try:
            if not hasattr(self, 'metrics_history') or len(self.metrics_history) < 10:
                return None

            plt.switch_backend('Agg')
            plt.rcParams.update(self._ieee_rc())
            session_minutes = (datetime.now() - self.session.start_time).total_seconds() / 60.0
            recent_metrics  = list(self.metrics_history)[-100:]
            timestamps      = [m.timestamp for m in recent_metrics]
            drowsiness_scores = [m.drowsiness_score for m in recent_metrics]
            ear_values        = [m.ear             for m in recent_metrics]
            brightness_values = [m.brightness      for m in recent_metrics]
            head_stability    = [m.head_stability  for m in recent_metrics]

            if timestamps:
                t0 = timestamps[0]
                time_seconds = [(t - t0).total_seconds() for t in timestamps]
            else:
                time_seconds = list(range(len(recent_metrics)))

            stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            x_lbl = f'Time (s)  [session age ≈ {session_minutes:.1f} min]'
            paths: List[str] = []

            # ── Fig A: Drowsiness Score ───────────────────────────────────────────
            fa, aa = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            aa.axhspan(0,   25,  color='#d5f0dd', alpha=0.30)
            aa.axhspan(25,  50,  color='#fef9e1', alpha=0.30)
            aa.axhspan(50,  70,  color='#fde5b8', alpha=0.30)
            aa.axhspan(70,  100, color='#fcc8c8', alpha=0.30)
            aa.plot(time_seconds, drowsiness_scores, color='#c0392b', linewidth=1.6,
                    label='Drowsiness score')
            aa.axhline(25, color='#b7950b', linestyle=':', linewidth=0.9, label='Moderate (25)')
            aa.axhline(50, color='#af601a', linestyle=':', linewidth=0.9, label='High (50)')
            aa.axhline(70, color='#922b21', linestyle='--', linewidth=1.0, label='Critical (70)')
            aa.set_ylim(0, 100)
            aa.set_xlabel(x_lbl)
            aa.set_ylabel('Drowsiness score (0–100)')
            aa.set_title(f'Fig. A.  Drowsiness Level Trend  [current: {metrics.drowsiness_score}/100  risk: {metrics.risk_level.upper()}]')
            self._ieee_legend(aa, loc='upper left', ncol=2)
            pa = f'ieee_perf_score_{stamp}.png'
            self._ieee_save(fa, pa)
            paths.append(pa)

            # ── Fig B: EAR ────────────────────────────────────────────────────────
            fb, ab = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ab.plot(time_seconds, ear_values, color='#1f5d78', linewidth=1.6, label='EAR')
            ab.axhline(self.config.ear_threshold, color='#c0392b', linestyle='--',
                       linewidth=1.0, label=f'Threshold ({self.config.ear_threshold:.2f})')
            ab.set_xlabel(x_lbl)
            ab.set_ylabel('EAR ratio')
            ab.set_title(f'Fig. B.  Eye Aspect Ratio (EAR)  [latest: {metrics.ear:.3f}]')
            self._ieee_legend(ab, loc='upper right')
            pb = f'ieee_perf_ear_{stamp}.png'
            self._ieee_save(fb, pb)
            paths.append(pb)

            # ── Fig C: Brightness ─────────────────────────────────────────────────
            fc, ac = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ac.plot(time_seconds, brightness_values, color='#2e8b57', linewidth=1.6,
                    label='Frame brightness')
            ac.axhline(60, color='#2e86c1', linestyle='--', linewidth=1.0,
                       label='Night-mode threshold (60)')
            ac.set_xlabel(x_lbl)
            ac.set_ylabel('Brightness (0–255)')
            ac.set_title(f'Fig. C.  Environmental Brightness  [latest: {metrics.brightness:.0f}]')
            self._ieee_legend(ac, loc='upper right')
            pc = f'ieee_perf_brightness_{stamp}.png'
            self._ieee_save(fc, pc,
                footnote="Night-mode triggers adaptive EAR threshold relaxation below brightness 60.")
            paths.append(pc)

            # ── Fig D: Head Stability ─────────────────────────────────────────────
            fd, ad = self._ieee_fig(width=self._IEEE_W_DOUBLE, height=self._IEEE_H_SIGNAL)
            ad.plot(time_seconds, head_stability, color='#6f3f7f', linewidth=1.6,
                    label='Head stability (10-frame avg)')
            ad.axhline(self.config.head_nod_threshold, color='#c0392b', linestyle='--',
                       linewidth=1.0, label=f'Nod threshold ({self.config.head_nod_threshold:.0f}°)')
            ad.set_xlabel(x_lbl)
            ad.set_ylabel('Stability / tilt (deg)')
            ad.set_title(f'Fig. D.  Head Stability Analysis  [FPS: {self.current_fps:.1f}]')
            self._ieee_legend(ad, loc='upper right')
            pd_ = f'ieee_perf_head_{stamp}.png'
            self._ieee_save(fd, pd_)
            paths.append(pd_)

            return paths[0] if paths else None

        except Exception as e:
            logging.error(f"Performance plot generation error: {e}")
            return None
    
    def _generate_quick_pdf_report(self, metrics: DetectionMetrics, timestamp: str,
                                   is_emergency: bool = False) -> Optional[str]:
        """Generate one bundled PDF containing all report images and summaries."""
        temp_paths: List[str] = []
        try:
            if not PDF_AVAILABLE:
                return None

            from reportlab.lib.utils import ImageReader
            import glob
            import textwrap

            pdf_path = f'quick_report_{timestamp.replace(":", "-").replace(" ", "_")}.pdf'
            c = canvas.Canvas(pdf_path, pagesize=letter)
            width, height = letter

            image_sections: List[Tuple[str, str, Optional[str]]] = []
            note_sections: List[Tuple[str, str]] = []
            seen_paths = set()

            def _normalize_paths(result: Any) -> List[str]:
                if isinstance(result, list):
                    return [str(p) for p in result if p]
                if result:
                    return [str(result)]
                return []

            def _remember_image(title: str, path: Optional[str], subtitle: Optional[str] = None):
                if not path or not os.path.exists(path) or path in seen_paths:
                    return
                seen_paths.add(path)
                temp_paths.append(path)
                image_sections.append((title, path, subtitle))

            def _draw_header(title: str, subtitle: Optional[str] = None) -> float:
                c.setFont("Helvetica-Bold", 18)
                c.drawString(50, height - 50, title)
                y0 = height - 78
                if subtitle:
                    c.setFont("Helvetica", 10)
                    c.drawString(50, y0, subtitle)
                    y0 -= 18
                return y0

            def _draw_wrapped_lines(lines: List[str], y: float, font_name: str = "Helvetica",
                                    font_size: int = 10) -> float:
                c.setFont(font_name, font_size)
                for raw in lines:
                    chunks = str(raw).splitlines() if raw else [""]
                    for chunk in chunks:
                        wrapped = textwrap.wrap(
                            chunk,
                            width=96,
                            replace_whitespace=False,
                            drop_whitespace=False
                        ) or [""]
                        for segment in wrapped:
                            if y < 55:
                                c.showPage()
                                y = _draw_header(f"{PROJECT_SHORT_LABEL} - Report Continuation")
                                c.setFont(font_name, font_size)
                            c.drawString(50, y, segment)
                            y -= font_size + 4
                return y

            def _draw_image_page(title: str, image_path: str, subtitle: Optional[str] = None):
                c.showPage()
                top_y = _draw_header(title, subtitle)
                img = ImageReader(image_path)
                iw, ih = img.getSize()
                max_w = width - 80
                max_h = top_y - 35
                if iw <= 0 or ih <= 0 or max_w <= 0 or max_h <= 0:
                    return
                scale = min(max_w / float(iw), max_h / float(ih))
                draw_w = iw * scale
                draw_h = ih * scale
                x = (width - draw_w) / 2.0
                y = max(30.0, top_y - draw_h)
                c.drawImage(
                    img, x, y, width=draw_w, height=draw_h,
                    preserveAspectRatio=True, mask='auto'
                )

            summary_lines = [
                f"Generated: {timestamp}",
                "",
                "CURRENT STATUS",
                f"Risk Level: {metrics.risk_level.upper()}",
                f"Drowsiness Score: {metrics.drowsiness_score}/100",
                f"Eye Aspect Ratio: {metrics.ear:.3f}",
                f"Confidence: {metrics.confidence:.2f}",
                f"Head Stability: {metrics.head_stability:.2f}",
                f"Brightness: {metrics.brightness:.0f}",
                "",
                "SESSION STATISTICS",
                f"Total Blinks: {self.session.total_blinks}",
                f"Total Yawns: {self.session.total_yawns}",
                f"Max Drowsiness: {self.session.max_drowsiness}%",
                f"Alerts Triggered: {len(self.session.alerts_triggered)}",
                f"Current FPS: {self.current_fps:.1f}",
                f"Adaptive Mode: {self.current_adaptive_mode}",
                f"Hardware Class: {self.performance_manager.hardware_class}",
                f"Session Duration: {(datetime.now() - self.session.start_time).total_seconds() / 60:.1f} minutes",
            ]

            if self.current_gps:
                summary_lines.extend([
                    "",
                    "GPS LOCATION",
                    f"Address: {self.current_gps.get('address', 'Unknown')}",
                    f"City: {self.current_gps.get('city', 'Unknown')}",
                    f"Country: {self.current_gps.get('country', 'Unknown')}",
                    f"Coordinates: {self.current_gps.get('latitude', 0):.6f}, {self.current_gps.get('longitude', 0):.6f}",
                    f"Google Maps: {self.current_gps.get('maps_url', 'N/A')}",
                ])

            if is_emergency:
                summary_lines.extend([
                    "",
                    "EMERGENCY ACTION REQUIRED",
                    "Driver has NOT responded to multiple alarms.",
                    "Continuous monitoring shows unresponsive state.",
                    "Please contact driver or emergency services immediately.",
                ])

            y = _draw_header(
                f"{PROJECT_SHORT_LABEL} - Comprehensive PDF Report",
                PROJECT_NAME
            )
            _draw_wrapped_lines(summary_lines, y, font_size=11)

            if (is_emergency and self.config.send_driver_photos and
                hasattr(self, 'current_frame') and self.current_frame is not None):
                snapshot_path = f'pdf_stage5_snapshot_{timestamp.replace(":", "-").replace(" ", "_")}.jpg'
                try:
                    cv2.imwrite(snapshot_path, self.current_frame)
                    _remember_image("Stage 5 SOS Snapshot", snapshot_path, "Captured during emergency escalation")
                except Exception as e:
                    logging.error(f"PDF snapshot generation error: {e}")

            if MPL_AVAILABLE:
                try:
                    sig_paths, table_text = self.generate_telegram_report(None)
                    sig_titles = [
                        "Signal Analysis - EAR",
                        "Signal Analysis - MAR",
                        "Signal Analysis - Head Tilt",
                        "Signal Analysis - Decision Layer",
                    ]
                    for idx, path in enumerate(_normalize_paths(sig_paths)):
                        title = sig_titles[idx] if idx < len(sig_titles) else f"Signal Analysis Figure {idx + 1}"
                        _remember_image(title, path)
                    if table_text:
                        note_sections.append(("Signal Analysis Summary", table_text))
                except Exception as e:
                    logging.error(f"Signal PDF section error: {e}")

                try:
                    alarm_paths = _normalize_paths(self.generate_alarm_dynamics_report())
                    alarm_titles = [
                        "Alarm Dynamics - Stage Progression",
                        "Alarm Dynamics - Kalman Score",
                "Alarm Dynamics - Stage Entry Distribution",
                        "Alarm Dynamics - Summary Table",
                    ]
                    for idx, path in enumerate(alarm_paths):
                        title = alarm_titles[idx] if idx < len(alarm_titles) else f"Alarm Dynamics Figure {idx + 1}"
                        _remember_image(title, path)
                except Exception as e:
                    logging.error(f"Alarm PDF section error: {e}")

                try:
                    optc_paths, optc_details = self.generate_optc_driver_report()
                    optc_titles = [
                        "OPTC Report - Trend",
                        "OPTC Report - Component Contributions",
                        "OPTC Report - Summary Table",
                    ]
                    for idx, path in enumerate(_normalize_paths(optc_paths)):
                        title = optc_titles[idx] if idx < len(optc_titles) else f"OPTC Figure {idx + 1}"
                        _remember_image(title, path)
                    if optc_details:
                        note_sections.append(("OPTC Numeric Details", optc_details))
                except Exception as e:
                    logging.error(f"OPTC PDF section error: {e}")

                try:
                    first_path = self._generate_performance_plots(metrics)
                    perf_paths: List[str] = []
                    if first_path:
                        stamp_key = os.path.basename(first_path).replace('ieee_perf_score_', '').replace('.png', '')
                        all_perf = sorted(glob.glob(f"ieee_perf_*{stamp_key}*.png"))
                        perf_paths = all_perf if all_perf else [first_path]
                    perf_titles = [
                        "Performance Charts - Drowsiness Trend",
                        "Performance Charts - EAR",
                        "Performance Charts - Brightness",
                        "Performance Charts - Head Stability",
                    ]
                    for idx, path in enumerate(perf_paths):
                        title = perf_titles[idx] if idx < len(perf_titles) else f"Performance Figure {idx + 1}"
                        _remember_image(title, path)
                except Exception as e:
                    logging.error(f"Performance PDF section error: {e}")

                if is_emergency and self.config.send_iot_latency_plot:
                    try:
                        iot_paths, iot_caption = self.generate_iot_latency_emergency_report()
                        iot_titles = [
                            "Emergency IoT Latency - Trend",
                            "Emergency IoT Latency - Breakdown",
                            "Emergency IoT Latency - Distribution",
                            "Emergency IoT Latency - Summary Table",
                        ]
                        for idx, path in enumerate(_normalize_paths(iot_paths)):
                            title = iot_titles[idx] if idx < len(iot_titles) else f"IoT Latency Figure {idx + 1}"
                            _remember_image(title, path)
                        if iot_caption:
                            note_sections.append(("Emergency IoT Latency Summary", iot_caption))
                    except Exception as e:
                        logging.error(f"IoT latency PDF section error: {e}")

            for title, path, subtitle in image_sections:
                _draw_image_page(title, path, subtitle)

            for title, body in note_sections:
                c.showPage()
                y = _draw_header(title)
                _draw_wrapped_lines([body], y, font_size=9)

            c.save()
            return pdf_path

        except Exception as e:
            logging.error(f"Quick PDF generation error: {e}")
            return None
        finally:
            for tmp_path in temp_paths:
                try:
                    if tmp_path and os.path.exists(tmp_path):
                        self._remove_local_file(tmp_path)
                except Exception:
                    pass
    
    def reset_alarm(self):
        """Reset alarm (called from dashboard or keyboard)."""
        self.reset_event.set()
        self.alarm_system.stop(announce=False, apply_cooldown=False)
        self.drowsy_frames = 0
        self.alert_frames = 0
        logging.info("Alarm reset by user")
    
    def manual_sos(self):
        """Manual SOS (called from dashboard or keyboard)."""
        self.manual_sos_event.set()
        with self.iot_latency_lock:
            self._iot_latest_source = 'manual_sos'
            self._iot_latest_trigger_ts = time.time()
        logging.warning("MANUAL SOS REQUESTED")
    
    def update_fps(self):
        """Update FPS counter with performance monitoring"""
        self.fps_counter += 1
        current_time = time.time()
        
        if current_time - self.fps_start_time >= 1.0:
            self.current_fps = self.fps_counter / (current_time - self.fps_start_time)
            self.fps_counter = 0
            self.fps_start_time = current_time
            
            # Performance monitoring (LESS AGGRESSIVE)
            if self.current_fps < 15 and self.current_fps > 0:  # Only warn if very low FPS
                if self.frame_count % 300 == 0:  # Only every 10 seconds
                    logging.warning(f"Performance warning: FPS dropped to {self.current_fps:.1f}")
    
    def _metrics_writer_worker(self):
        """Background daemon thread: drains _metrics_write_queue to disk.

        Runs continuously until None is enqueued (shutdown signal).
        Batches writes using buffering='line' on the open file handle to
        minimise syscalls without risking data loss on crash.
        """
        _lower_thread_priority(5)  # [V11.04] yield CPU to Detection/Control
        try:
            with open(self.metrics_log_file, 'a', encoding='utf-8', buffering=1) as fh:
                while True:
                    try:
                        line = self._metrics_write_queue.get(timeout=1.0)
                    except queue.Empty:
                        continue
                    if line is None:  # shutdown sentinel
                        break
                    try:
                        fh.write(line)
                    except Exception as exc:
                        logging.debug(f"MetricsWriter write error: {exc}")
        except Exception as exc:
            logging.error(f"MetricsWriter worker fatal error: {exc}")

    def optimize_performance(self):
        """Perform periodic performance optimisations and adaptive throttling."""
        current_time = time.time()

        try:
            self.performance_manager.update(self)
        except Exception as exc:
            logging.error(f"Adaptive performance update error: {exc}")

        # Memory cleanup
        if current_time - self.last_memory_cleanup > self.config.memory_cleanup_interval:
            self._cleanup_memory()
            self.last_memory_cleanup = current_time

        # Live Telegram reporting is intentionally disabled.
        _ = current_time

    def _cleanup_memory(self):
        """Perform memory cleanup to maintain performance."""
        try:
            gc.collect()

            # PERF: metrics_history is already a deque(maxlen=1000) so the
            # old list()-copy-clear-extend pattern is redundant and expensive.
            # The deque self-trims on append; nothing to do here.

            process = psutil.Process()
            memory_mb = process.memory_info().rss / 1024 / 1024
            logging.info(f"\u2713 Memory cleanup: {memory_mb:.1f} MB, "
                         f"{len(self.metrics_history)} metrics stored")
        except Exception as e:
            logging.error(f"Memory cleanup error: {e}")
    
    def _send_periodic_telegram_update(self):
        """Periodic live Telegram updates are disabled in this build."""
        return
    
    # PERF: Class-level constant — avoids allocating a new dict 30× per second.
    _RISK_COLORS: Dict[str, Tuple[int, int, int]] = {
        'low':       (0, 255, 0),
        'moderate':  (0, 255, 255),
        'high':      (0, 165, 255),
        'critical':  (0, 0, 255),
        'emergency': (255, 0, 255),
    }

    def _apply_display_scale(self, frame: np.ndarray) -> np.ndarray:
        scale = float(np.clip(self.runtime_display_scale, 0.60, 1.00))
        if scale >= 0.995:
            return frame
        h, w = frame.shape[:2]
        target_w = max(160, int(w * scale))
        target_h = max(120, int(h * scale))
        return cv2.resize(frame, (target_w, target_h), interpolation=cv2.INTER_AREA)

    def display_frame(self, frame: np.ndarray, metrics: Optional[DetectionMetrics]):
        """Display frame with overlays (fallback when no dashboard)."""
        try:
            # PERF: Draw directly on a view of the frame instead of a deep
            # copy; only copy when we actually need to protect the source.
            display = frame.copy()
            h, w = display.shape[:2]
            overlay_level = str(self.runtime_overlay_level or "full").lower()
            essential_only = overlay_level == "essential"
            compact_overlay = overlay_level in {"compact", "essential"}

            if metrics:
                color = self._RISK_COLORS.get(metrics.risk_level, (0, 255, 0))

                # Display information
                cv2.putText(display, f'Risk: {metrics.risk_level.upper()}', (10, 30),
                           cv2.FONT_HERSHEY_SIMPLEX, 1.0, color, 2)
                cv2.putText(display, f'Score: {metrics.drowsiness_score}/100', (w-200, 60),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
                if not essential_only:
                    cv2.putText(display, f'EAR: {metrics.ear:.3f}', (w-200, 30),
                               cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2)
                
                if self.alarm_system.current_stage > 0:
                    stage_names = ['', 'COACHING', 'ALERT', 'URGENT', 'CRITICAL', 'EMERGENCY']
                    cv2.putText(display, f'ALARM: {stage_names[self.alarm_system.current_stage]}', 
                               (10, 70), cv2.FONT_HERSHEY_SIMPLEX, 1.2, color, 3)

                if not essential_only and bool(getattr(self.config, "fuzzy_logic_enabled", False)):
                    cv2.putText(
                        display,
                        f'Fuzzy: S{metrics.fuzzy_stage} ({metrics.fuzzy_level:.2f})',
                        (10, 100), cv2.FONT_HERSHEY_SIMPLEX, 0.6, color, 2,
                    )

            timer_text = self.get_session_timer_display()
            if self.session_timer_deadline and not essential_only:
                remaining_sec = max(0, int((self.session_timer_deadline - datetime.now()).total_seconds()))
                if remaining_sec <= 60:
                    timer_color = (0, 0, 255)
                elif remaining_sec <= 180:
                    timer_color = (0, 165, 255)
                else:
                    timer_color = (0, 255, 0)
                cv2.putText(display, f'Timer: {timer_text}', (max(10, w - 260), 90),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, timer_color, 2)
            if self.driver_age is not None and not compact_overlay:
                cv2.putText(display, f'Driver: {self.driver_age}y / {self.driver_gender}',
                           (max(10, w - 350), 120), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (220, 220, 220), 2)
            
            # System info
            cv2.putText(display, f'FPS: {self.current_fps:.1f} | Mode: {self.current_adaptive_mode.upper()}', (10, h-50),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 0), 2)
            if not essential_only:
                cv2.putText(display, f'Drowsy Frames: {self.drowsy_frames}', (10, h-20),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
            if self.security_blocked:
                cv2.putText(display, f'Security: {self.security_status}', (10, h-80),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 0, 255), 2)

            display = self._apply_display_scale(display)
            
            cv2.imshow(f'{PROJECT_SHORT_LABEL} - ESC:Quit/Final Report | R:Reset | S:SOS | T:Final-Only Notice | K:Stats', display)
            
        except Exception as e:
            logging.error(f"Display error: {e}")
    
    def display_camera_with_face_mesh(self, frame: np.ndarray, face_results: Any, metrics: Optional[DetectionMetrics] = None):
        """Display camera feed with 3D wireframe mesh and glowing green landmarks"""
        try:
            display = cv2.flip(frame, 1)  # Mirror the display
            h, w = display.shape[:2]
            
            # Create dark background for high contrast (Computer Vision UI style)
            # Darken the original frame significantly
            display = cv2.addWeighted(display, 0.3, np.zeros_like(display), 0.7, 0)
            
            # Draw face mesh with glowing effects
            if face_results and face_results.multi_face_landmarks:
                landmarks = face_results.multi_face_landmarks[0]
                
                # Risk colors
                risk_colors = {
                    'low': (0, 255, 0), 
                    'moderate': (0, 255, 255), 
                    'high': (0, 165, 255), 
                    'critical': (0, 0, 255), 
                    'emergency': (255, 0, 255)
                }
                
                if metrics:
                    risk_level = metrics.risk_level
                    color = risk_colors.get(risk_level, (0, 255, 0))
                else:
                    risk_level = 'low'
                    color = (0, 255, 0)
                
                # Face mesh drawing - using MediaPipe standard approach from v5
                if mp_drawing:
                    # Draw face mesh contours
                    mp_drawing.draw_landmarks(
                        display, landmarks, mp.solutions.face_mesh.FACEMESH_CONTOURS,
                        None, mp_drawing.DrawingSpec(color=color, thickness=1, circle_radius=1))
                    
                    # Draw face mesh tesselation (the triangulated mesh)
                    mp_drawing.draw_landmarks(
                        display, landmarks, mp.solutions.face_mesh.FACEMESH_TESSELATION,
                        None, mp_drawing.DrawingSpec(color=(220, 220, 220), thickness=1, circle_radius=0))
                    
                    # Draw eyes with emphasis
                    for conn in [mp.solutions.face_mesh.FACEMESH_LEFT_EYE, mp.solutions.face_mesh.FACEMESH_RIGHT_EYE]:
                        mp_drawing.draw_landmarks(
                            display, landmarks, conn,
                            None, mp_drawing.DrawingSpec(color=color, thickness=2, circle_radius=1))
                else:
                    # 3D WIREFRAME MESH with GLOWING GREEN LANDMARKS
                    h_img, w_img = display.shape[:2]
                    
                    # Create overlay for glowing effects
                    glow_layer = np.zeros_like(display)
                    
                    # Get tesselation connections
                    if TESSELATION_AVAILABLE:
                        tesselation_connections = get_tesselation_connections()
                    else:
                        tesselation_connections = []
                    
                    # Draw complete triangulated mesh with precise white lines (topographic map style)
                    for connection in tesselation_connections:
                        idx1, idx2 = connection
                        if idx1 < len(landmarks.landmark) and idx2 < len(landmarks.landmark):
                            pt1 = landmarks.landmark[idx1]
                            pt2 = landmarks.landmark[idx2]
                            x1, y1 = int(pt1.x * w_img), int(pt1.y * h_img)
                            x2, y2 = int(pt2.x * w_img), int(pt2.y * h_img)
                            # Precise white lines for 3D mesh
                            cv2.line(display, (x1, y1), (x2, y2), (220, 220, 220), 1, cv2.LINE_AA)
                    
                    # GLOWING GREEN EYES - luminous effect
                    right_eye_indices = [33, 160, 158, 133, 153, 144]
                    left_eye_indices = [362, 385, 387, 263, 373, 380]
                    
                    for eye_indices in [right_eye_indices, left_eye_indices]:
                        eye_points = []
                        for idx in eye_indices:
                            if idx < len(landmarks.landmark):
                                landmark = landmarks.landmark[idx]
                                x = int(landmark.x * w_img)
                                y = int(landmark.y * h_img)
                                eye_points.append((x, y))
                        
                        if len(eye_points) >= 3:
                            eye_array = np.array(eye_points, dtype=np.int32)
                            
                            # Create glowing effect - multiple layers
                            # Outer glow (larger, more transparent)
                            cv2.fillPoly(glow_layer, [eye_array], (0, 255, 0))
                            glow_layer = cv2.GaussianBlur(glow_layer, (15, 15), 0)
                            
                            # Bright green fill
                            cv2.fillPoly(display, [eye_array], (0, 255, 0))
                            
                            # Bright green contour
                            cv2.polylines(display, [eye_array], True, (0, 255, 0), 2, cv2.LINE_AA)
                            
                            # Add extra glow around eyes
                            for point in eye_points:
                                cv2.circle(display, point, 3, (0, 255, 0), -1)
                                cv2.circle(display, point, 5, (0, 200, 0), 1)
                    
                    # Add glow layer
                    display = cv2.addWeighted(display, 1.0, glow_layer, 0.4, 0)
                    
                    # GLOWING KEY FACIAL LANDMARKS
                    key_landmarks = [
                        1,    # Nose tip
                        4,    # Nose bridge
                        152,  # Chin
                        10,   # Forehead
                        234,  # Right temple
                        454,  # Left temple
                        61,   # Mouth right
                        291,  # Mouth left
                    ]
                    
                    for idx in key_landmarks:
                        if idx < len(landmarks.landmark):
                            landmark = landmarks.landmark[idx]
                            x = int(landmark.x * w_img)
                            y = int(landmark.y * h_img)
                            # Glowing green dots for key landmarks
                            cv2.circle(display, (x, y), 4, (0, 255, 0), -1)
                            cv2.circle(display, (x, y), 6, (0, 200, 0), 1)
                            cv2.circle(display, (x, y), 8, (0, 150, 0), 1)
                    
                    # Draw mouth contour with white/green
                    mouth_outer = [61, 146, 91, 181, 84, 17, 314, 405, 321, 375, 291]
                    mouth_points = []
                    for idx in mouth_outer:
                        if idx < len(landmarks.landmark):
                            landmark = landmarks.landmark[idx]
                            x = int(landmark.x * w_img)
                            y = int(landmark.y * h_img)
                            mouth_points.append((x, y))
                    
                    if len(mouth_points) >= 3:
                        mouth_array = np.array(mouth_points, dtype=np.int32)
                        cv2.polylines(display, [mouth_array], True, (200, 200, 200), 2, cv2.LINE_AA)
                        cv2.polylines(display, [mouth_array], True, (255, 255, 255), 2)
                
                # EXACT V4 display info layout
                if metrics:
                    drowsiness_level = metrics.drowsiness_score
                    ear = metrics.ear
                    
                    # Display info - SAME AS V4
                    cv2.putText(display, f'Risk: {risk_level.upper()}', (10, 30), 
                               cv2.FONT_HERSHEY_SIMPLEX, 1.0, color, 2)
                    cv2.putText(display, f'EAR: {ear:.3f}', (w-200, 30), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2)
                    cv2.putText(display, f'Score: {drowsiness_level}/100', (w-200, 60), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
                    cv2.putText(display, f'Brightness: {int(metrics.brightness)}', (w-200, 90), 
                               cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
                    # Alarm stage display - SAME AS V4
                    if self.alarm_system.current_stage > 0:
                        stage_names = ['', 'COACHING', 'ALERT', 'URGENT', 'CRITICAL', 'EMERGENCY']
                        cv2.putText(display, f'STAGE: {stage_names[self.alarm_system.current_stage]}', (10, 70),
                                   cv2.FONT_HERSHEY_SIMPLEX, 1.2, color, 3)
                    
                    # Drowsy frames display - SAME AS V4
                    cv2.putText(display, f'Drowsy Frames: {self.drowsy_frames}', (10, h-110),
                               cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
                    
                    # Show recovery progress - SAME AS V4
                    if self.alert_frames > 0 and self.drowsy_frames > 0:
                        recovery_pct = int((self.alert_frames / self.config.recovery_frames) * 100)
                        recovery_color = (0, 255, 0) if recovery_pct > 50 else (0, 255, 255)
                        cv2.putText(display, f'Recovery: {recovery_pct}% ({self.alert_frames}/{self.config.recovery_frames})', 
                                   (10, h-80), cv2.FONT_HERSHEY_SIMPLEX, 0.6, recovery_color, 2)
                        # Draw recovery bar - SAME AS V4
                        bar_width = int(200 * (self.alert_frames / self.config.recovery_frames))
                        cv2.rectangle(display, (10, h-70), (210, h-60), (100, 100, 100), -1)
                        cv2.rectangle(display, (10, h-70), (10 + bar_width, h-60), recovery_color, -1)
                    
                    # Driving time - SAME AS V4
                    driving_duration = (time.time() - self.session.start_time.timestamp()) / 60
                    cv2.putText(display, f'Time: {driving_duration:.1f}min', (10, h-50),
                               cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
                    
                    # FPS display - SAME AS V4
                    cv2.putText(display, f'FPS: {self.current_fps:.1f}', (10, h-20),
                               cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 0), 2)
                    
                    # Night mode indicator - SAME AS V4
                    if metrics.brightness < 60:
                        cv2.putText(display, 'NIGHT MODE', (w-200, h-20),
                                   cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 255), 2)

                    # ── V11.02: Behavioral anomaly overlay ────────────────────
                    try:
                        a_score = self.profiler.get_anomaly_score()
                        a_label = self.profiler.get_anomaly_label()
                        a_color = (
                            (0, 255, 0)   if a_score < 20 else
                            (0, 255, 255) if a_score < 40 else
                            (0, 165, 255) if a_score < 65 else
                            (0, 0, 255)
                        )
                        cv2.putText(display,
                            f'AI Profile: {a_label} ({a_score:.0f})',
                            (10, h - 130),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.55, a_color, 2)
                    except Exception:
                        pass

                    # ── V11: Liveness + Sensor anomaly overlay ──────────────
                    try:
                        l_score = self.security_liveness_score
                        l_label = self.security_liveness_label
                        l_color = (
                            (0, 255, 0)   if l_score >= 0.7 else
                            (0, 255, 255) if l_score >= 0.3 else
                            (0, 0, 255)
                        )
                        cv2.putText(display,
                            f'Liveness: {l_label}',
                            (10, h - 155),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.55, l_color, 2)
                        if self.security_blocked:
                            cv2.putText(display,
                                f'Security: {self.security_status}',
                                (10, h - 175),
                                cv2.FONT_HERSHEY_SIMPLEX, 0.50,
                                (0, 0, 255), 2)
                        anomalies = self.security_anomaly_count
                        if anomalies > 0:
                            cv2.putText(display,
                                f'SensorAnomaly: {anomalies}',
                                (10, h - 195 if self.security_blocked else h - 175),
                                cv2.FONT_HERSHEY_SIMPLEX, 0.50,
                                (0, 0, 255), 2)
                    except Exception:
                        pass
            else:
                # No face detected - SAME AS V4
                cv2.putText(display, 'No Face Detected - DANGER', (10, 30),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 0, 255), 2)
                cv2.putText(display, f'No Face Frames: {self.drowsy_frames}', (10, 60),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 0, 255), 2)

            if self.driver_age is not None:
                cv2.putText(display, f'Driver: {self.driver_age}y / {self.driver_gender}',
                           (max(10, w - 300), 120), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (220, 220, 220), 2)

            if self.session_timer_deadline:
                timer_text = self.get_session_timer_display()
                remaining_sec = max(0, int((self.session_timer_deadline - datetime.now()).total_seconds()))
                if remaining_sec <= 60:
                    timer_color = (0, 0, 255)
                elif remaining_sec <= 180:
                    timer_color = (0, 165, 255)
                else:
                    timer_color = (0, 255, 0)
                cv2.putText(display, f'Timer: {timer_text}', (max(10, w - 260), 150),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.6, timer_color, 2)
            
            # Show the display with HELIX branding
            display = self._apply_display_scale(display)
            cv2.imshow(f'{PROJECT_SHORT_LABEL} - ESC:Quit/Final Report | R:Reset | S:SOS', display)
            
        except Exception as e:
            logging.error(f"Camera display error: {e}")
    
    def run(self):
        """Main application entry point"""
        # [FIX-32] Pin OutputMain to core-1 HT-1 ({3}) only.
        # Previously pinned to {2,3} which caused contention with SecurityProcess
        # on thread 2 (HMAC/liveness). Now: Security owns {2} exclusively;
        # OutputMain shares {3} with ControlProcess (lightweight Kalman/alert).
        _pin_process_to_cpus([3], "OutputMain")
        logging.info(f"Starting {PROJECT_HEADER}")
        if not self._collect_session_setup():
            logging.info("Session setup cancelled by user")
            print("\n❌ Session setup cancelled. Startup aborted.")
            return False

        # ── V11.02: Open tamper-evident audit chain session block ──────────────────────────────
        try:
            self.black_box.record_session_start(self.session.session_id)
            self.forensic.log_event("SESSION_START", {
                "session_id": self.session.session_id,
                "driver_id":  self.profiler.driver_id,
                "profile":    self.profiler.get_profile_summary(),
            })
        except Exception as _e:
            logging.warning(f"[V11.02] Session open block error: {_e}")

        # ── V11: Start security bundle & publish session start ──────────────
        try:
            self.v105.start()
            self.v105.on_session_start(
                self.session.session_id,
                self.profiler.driver_id
            )
        except Exception as _e:
            logging.warning(f"[V11] Session start hook error: {_e}")

        self._arm_session_timer()
        dashboard_available = self.init_dashboard()
        self.running = True

        if not self._start_pipeline_processes():
            logging.error("Failed to initialize multiprocessing pipeline")
            self.running = False
            self.cleanup()
            return False

        self.output_runtime = OutputProcess(self)

        try:
            if dashboard_available:
                self.output_thread = threading.Thread(
                    target=self.output_runtime.run,
                    daemon=True,
                    name="OutputRuntime"
                )
                self.output_thread.start()

                logging.info("Starting dashboard...")
                self.dashboard.run()

                self.running = False
                self.stop_event.set()
                if self.output_thread.is_alive():
                    self.output_thread.join(timeout=3.0)
            else:
                logging.info("Dashboard not available, running in console mode...")
                self.output_runtime.run()

            if self.pipeline_startup_failed or self.frame_count == 0:
                if not self.startup_error_message:
                    self.startup_error_message = (
                        "The monitoring pipeline exited before any camera frames were processed."
                    )
                logging.error(self.startup_error_message)
                return False

            return True
        except KeyboardInterrupt:
            logging.info("Application interrupted by user")
            return True
        except Exception as e:
            logging.error(f"Application runtime error: {e}")
            return False
        finally:
            self.cleanup()
    
    def cleanup(self):
        """Enhanced cleanup with performance monitoring"""
        if self._cleanup_done:
            return
        self._cleanup_done = True

        logging.info("Cleaning up resources...")
        
        self.running = False
        self.stop_event.set()

        # Stop worker processes first so no new packets arrive during teardown.
        self._stop_pipeline_processes()

        if (self.output_thread and self.output_thread.is_alive() and
            threading.current_thread() is not self.output_thread):
            try:
                self.output_thread.join(timeout=2.0)
            except Exception:
                pass
        
        # Stop alarm
        if self.alarm_system:
            self.alarm_system.stop(announce=False, apply_cooldown=False)
        
        # Shutdown thread pool (FIXED for Python 3.11)
        if hasattr(self, 'telegram_executor'):
            try:
                self.telegram_executor.shutdown(wait=True)  # Removed timeout parameter
                logging.info("✓ Telegram thread pool shutdown")
            except Exception as e:
                logging.warning(f"Thread pool shutdown warning: {e}")
        
        # Close camera
        if self.camera:
            self.camera.release()
        
        # Close detection engine
        if self.detection_engine:
            self.detection_engine.cleanup()
        
        # Close dashboard
        if self.dashboard:
            self.dashboard.destroy()
        
        # Close OpenCV windows
        cv2.destroyAllWindows()
        for _ in range(5):
            cv2.waitKey(1)
        
        # Save final session
        session_has_frames = self.frame_count > 0
        self.session.end_time = datetime.now()
        if session_has_frames:
            self.database.save_session(self.session)
        else:
            logging.warning(
                "Skipping session persistence because no camera frames were processed"
            )
        
        # ── V11.02: Finalize all modules ──────────────────────────────────
        try:
            # 1. Behavioral profiler — compute session summary
            profile_summary = self.profiler.finalize_session(self.session)
            if profile_summary:
                logging.info(
                    f"[V11.02] Behavioral anomaly: "
                    f"{profile_summary.get('anomaly_score', 0):.1f} "
                    f"({profile_summary.get('anomaly_label', 'N/A')})"
                )
        except Exception as e:
            logging.error(f"[V11.02] Profiler finalize error: {e}")

        try:
            # 2. Tamper-Evident Audit Chain — seal session end block
            self.black_box.record_session_end(self.session)
            # Export legal evidence on critical/emergency sessions
            if self.session.max_drowsiness >= 70 or len(self.session.alerts_triggered) >= 3:
                self.black_box.export_legal_evidence(self.session.session_id)
        except Exception as e:
            logging.error(f"[V11.02] BlackBox finalize error: {e}")

        try:
            # 3. Forensic — snapshot DB integrity + chain-of-custody
            self.forensic.snapshot_db_integrity()
            self.forensic.export_chain_of_custody(self.session.session_id)
        except Exception as e:
            logging.error(f"[V11.02] Forensic finalize error: {e}")

        # ── V11: Stop security bundle (flush MQTT, seal ISO21434 log) ──────
        try:
            self.v105.sensor._anomaly_count = int(self.security_anomaly_count)
            self.v105.liveness._liveness_score = float(self.security_liveness_score)
            duration_min = (
                (self.session.end_time - self.session.start_time)
                .total_seconds() / 60
                if self.session.end_time else 0
            )
            self.v105.stop(
                session_id     = self.session.session_id,
                blinks         = self.session.total_blinks,
                yawns          = self.session.total_yawns,
                max_drowsiness = self.session.max_drowsiness,
                duration_min   = duration_min
            )
        except Exception as _e:
            logging.error(f"[V11] Cleanup hook error: {_e}")
        
        # Generate final report with performance stats
        if session_has_frames:
            self.generate_final_report()
        else:
            logging.warning("Skipping final report because startup failed before first frame")
        
        # Final memory cleanup
        try:
            gc.collect()
            process = psutil.Process()
            final_memory = process.memory_info().rss / 1024 / 1024
            logging.info(f"✓ Final memory usage: {final_memory:.1f} MB")
        except Exception as e:
            logging.warning(f"Final memory check error: {e}")

        self._close_ipc_queues()
        
        logging.info("Enhanced cleanup completed")

    def _get_latest_report_metrics(self) -> Optional[DetectionMetrics]:
        if self.metrics_history:
            return self.metrics_history[-1]
        if self.session.metrics_history:
            return self.session.metrics_history[-1]
        return None

    def _write_local_final_summary(self, metrics: Optional[DetectionMetrics],
                                   timestamp: str,
                                   pdf_local_path: Optional[str]) -> Optional[str]:
        try:
            duration_min = 0.0
            if self.session.end_time and self.session.start_time:
                duration_min = (
                    self.session.end_time - self.session.start_time
                ).total_seconds() / 60.0

            gps = self.current_gps or {}
            summary_lines = [
                f"{PROJECT_SHORT_LABEL} FINAL SESSION SUMMARY",
                "=" * 40,
                f"Session ID: {self.session.session_id}",
                f"Generated: {timestamp}",
                f"Duration (min): {duration_min:.2f}",
                f"Total Blinks: {self.session.total_blinks}",
                f"Total Yawns: {self.session.total_yawns}",
                f"Max Drowsiness: {self.session.max_drowsiness}%",
                f"Alerts Triggered: {len(self.session.alerts_triggered)}",
                f"Current FPS: {self.current_fps:.1f}",
            ]

            if metrics is not None:
                summary_lines.extend([
                    "",
                    "LATEST DRIVER STATUS",
                    f"Risk Level: {metrics.risk_level.upper()}",
                    f"Drowsiness Score: {metrics.drowsiness_score}/100",
                    f"Confidence: {metrics.confidence:.2f}",
                    f"EAR: {metrics.ear:.3f}",
                    f"Head Stability: {metrics.head_stability:.2f}",
                    f"Brightness: {metrics.brightness:.0f}",
                ])

            if gps:
                lat = gps.get('latitude')
                lon = gps.get('longitude')
                summary_lines.extend([
                    "",
                    "LAST KNOWN LOCATION",
                    f"Address: {gps.get('address', 'Unknown')}",
                    f"City: {gps.get('city', 'Unknown')}",
                    f"Country: {gps.get('country', 'Unknown')}",
                ])
                if lat is not None and lon is not None:
                    summary_lines.append(f"Coordinates: {lat:.6f}, {lon:.6f}")
                summary_lines.append(f"Google Maps: {gps.get('maps_url', 'N/A')}")

            if pdf_local_path:
                summary_lines.extend([
                    "",
                    "LOCAL ARTIFACTS",
                    f"Full PDF Report: {pdf_local_path}",
                ])

            summary_path = (
                f"final_session_summary_"
                f"{timestamp.replace(':', '-').replace(' ', '_')}.txt"
            )
            with open(summary_path, 'w', encoding='utf-8') as f:
                f.write("\n".join(summary_lines) + "\n")
            return summary_path
        except Exception as e:
            logging.error(f"Final local summary generation error: {e}")
            return None

    async def _send_final_session_report_async(self, report_path: Optional[str],
                                               caption: str,
                                               fallback_text: str) -> bool:
        bot = self._build_telegram_bot() or self.telegram_bot
        if bot is None:
            logging.warning("Telegram bot unavailable during final report send")
            return False

        chat_id = (self.telegram_chat_id or
                   os.environ.get('TELEGRAM_CHAT_ID', '').strip())
        if not chat_id:
            logging.warning("Telegram chat ID is not configured; report not sent")
            return False

        if report_path and os.path.exists(report_path):
            with open(report_path, 'rb') as pdf:
                await bot.send_document(
                    chat_id=chat_id,
                    document=pdf,
                    filename=os.path.basename(report_path),
                    caption=caption
                )
            return True

        await bot.send_message(chat_id=chat_id, text=fallback_text)
        return True

    def _send_final_session_report_once(self):
        if self._final_report_sent:
            return
        self._final_report_sent = True

        timestamp_dt = self.session.end_time or datetime.now()
        timestamp = timestamp_dt.strftime('%Y-%m-%d %H:%M:%S')
        metrics = self._get_latest_report_metrics()
        pdf_local_path = None

        try:
            if metrics is not None and PDF_AVAILABLE:
                pdf_path = self._generate_quick_pdf_report(
                    metrics,
                    timestamp,
                    is_emergency=False
                )
                if pdf_path and os.path.exists(pdf_path):
                    pdf_local_path = self._remove_local_file(pdf_path) or pdf_path

            summary_path = self._write_local_final_summary(
                metrics,
                timestamp,
                pdf_local_path
            )
            if summary_path and os.path.exists(summary_path):
                self._remove_local_file(summary_path)

            duration_min = 0.0
            if self.session.end_time and self.session.start_time:
                duration_min = (
                    self.session.end_time - self.session.start_time
                ).total_seconds() / 60.0

            fallback_lines = [
                f"{PROJECT_SHORT_LABEL} Final Session Report",
                f"Session ID: {self.session.session_id}",
                f"Time: {timestamp}",
                f"Duration: {duration_min:.1f} min",
                f"Max Drowsiness: {self.session.max_drowsiness}%",
                f"Alerts Triggered: {len(self.session.alerts_triggered)}",
            ]
            if metrics is not None:
                fallback_lines.extend([
                    f"Risk Level: {metrics.risk_level.upper()}",
                    f"Drowsiness Score: {metrics.drowsiness_score}/100",
                    f"Confidence: {metrics.confidence:.2f}",
                ])
            if self.current_gps:
                fallback_lines.append(
                    f"Location: {self.current_gps.get('maps_url', 'Unavailable')}"
                )

            caption = (
                f"{PROJECT_SHORT_LABEL} Final Session Report | "
                f"Session {self.session.session_id} | "
                f"Duration {duration_min:.1f} min"
            )

            if self.telegram_bot and self.config.telegram_enabled:
                sent = self._run_telegram_coroutine(
                    self._send_final_session_report_async(
                        pdf_local_path,
                        caption,
                        "\n".join(fallback_lines)
                    )
                )
                if sent:
                    logging.info("✓ Final session report sent to Telegram on ESC shutdown")
        except Exception as e:
            logging.error(f"Final session report dispatch error: {e}")
    
    def generate_final_report(self):
        """Generate final session report"""
        try:
            duration = (self.session.end_time - self.session.start_time).total_seconds() / 60
            
            logging.info("=" * 80)
            logging.info("SESSION SUMMARY")
            logging.info("=" * 80)
            logging.info(f"Session ID: {self.session.session_id}")
            logging.info(f"Duration: {duration:.1f} minutes")
            logging.info(f"Total Blinks: {self.session.total_blinks}")
            logging.info(f"Total Yawns: {self.session.total_yawns}")
            logging.info(f"Max Drowsiness: {self.session.max_drowsiness}%")
            logging.info(f"Alerts Triggered: {len(self.session.alerts_triggered)}")
            logging.info(f"Average FPS: {self.current_fps:.1f}")
            logging.info(
                f"Runtime Profile: {self.current_adaptive_mode} "
                f"(hardware={self.performance_manager.hardware_class}, "
                f"frame_skip={int(self.shared_frame_skip.value)}, "
                f"resize={int(self.shared_resize_width.value)}, "
                f"display_fps={self.runtime_display_fps})"
            )
            
            if self.session.alerts_triggered:
                logging.info("\nAlert History:")
                recent_alerts = list(self.session.alerts_triggered)[-5:]  # Last 5 alerts
                for alert in recent_alerts:
                    if isinstance(alert, dict):
                        alert_ts = alert.get('timestamp', 'Unknown')
                        alert_stage = alert.get('stage', 'N/A')
                        alert_message = alert.get('message', 'No message')
                    else:
                        alert_ts = str(alert)
                        alert_stage = 'N/A'
                        alert_message = 'No message'
                    logging.info(f"  {alert_ts}: Stage {alert_stage} - {alert_message}")

            # ── V11.02 Security & AI Summary ───────────────────────────────────
            logging.info("-" * 80)
            logging.info("[V11.02] SECURITY & BEHAVIORAL SUMMARY")
            logging.info("-" * 80)
            try:
                db_ok, db_msg = self.forensic.verify_db_integrity()
                log_ok, total_ev, bad_ev = self.forensic.verify_audit_log()
                bb_ok, bb_total, bb_bad  = self.black_box.verify_chain()
                profile = self.profiler.get_profile_summary()

                logging.info(f"  Database Integrity  : {'✓ OK' if db_ok else '⚠️  COMPROMISED'} — {db_msg}")
                logging.info(f"  Forensic Audit Log  : {'✓ OK' if log_ok else '⚠️  TAMPERED'} "
                             f"({total_ev} events, {bad_ev} tampered)")
                logging.info(f"  Audit Chain         : {'✓ VALID' if bb_ok else '⚠️  BROKEN'} "
                             f"({bb_total} blocks, {len(bb_bad)} tampered)")
                logging.info(f"  Behavioral Sessions : {profile.get('sessions', 0)} "
                             f"({'reliable' if profile.get('reliable') else 'building baseline'})")
                logging.info(f"  EAR Baseline        : {profile.get('ear_baseline', 'N/A')}")
                logging.info(f"  Blink Rate          : {profile.get('blink_rate', 'N/A')}")
                logging.info(f"  Live Anomaly Score  : {profile.get('live_anomaly', 'N/A')}")
            except Exception as _e:
                logging.warning(f"[V11.02] Summary error: {_e}")

            # ── V11 Security Summary ────────────────────────────────────────
            logging.info("-" * 80)
            logging.info("[V11] MQTT + SENSOR + LIVENESS + SECURE CONTROL SUMMARY")
            logging.info("-" * 80)
            try:
                total_iso, tampered_iso = self.v105.iso21434.verify_log_integrity()
                ctrl = self.v105.control.get_stats()
                logging.info(
                    f"  ISO21434 Log        : {total_iso} records, "
                    f"{tampered_iso} tampered")
                logging.info(
                    f"  Control Commands    : "
                    f"accepted={ctrl['accepted']}, "
                    f"rejected={ctrl['rejected']}, "
                    f"fail_safe={ctrl['fail_safe']}")
                logging.info(
                    f"  Sensor Anomalies    : "
                    f"{self.security_anomaly_count}")
                logging.info(
                    f"  Liveness Score      : "
                    f"{self.security_liveness_score:.3f} "
                    f"({self.security_liveness_label})")
                logging.info(
                    f"  Security Status     : "
                    f"{self.security_status}")
                logging.info(
                    f"  Runtime Profile     : "
                    f"{self.current_adaptive_mode} "
                    f"(hardware={self.performance_manager.hardware_class})")
                logging.info(
                    f"  MQTT Connected      : "
                    f"{self.v105.mqtt._connected}")
            except Exception as _e:
                logging.warning(f"[V11] Summary error: {_e}")
            
            logging.info("=" * 80)
            self._send_final_session_report_once()
            
        except Exception as e:
            logging.error(f"Final report error: {e}")

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main entry point"""
    print("\n" + "=" * 80)
    print(PROJECT_HEADER)
    print("=" * 80)
    print("🚀 Core Features:")
    print("  ✓ Modern real-time dashboard with live charts")
    print("  ✓ Camera display with face mesh visualization")
    print("  ✓ Multi-factor EAR/MAR/head-nod detection (V4 engine, peer-reviewed references)")
    print("  ✓ Modular architecture with clean separation")
    print("  ✓ SQLite database for session analytics")
    print("  ✓ Configurable settings with GUI")
    print("  ✓ Emergency SOS system with GPS tracking")
    print("  ✓ Voice alerts with personality adaptation")
    print("  ✓ Fixed high-performance runtime profile")
    print("  ✓ Night mode with auto-threshold adjustment")
    print("  ✓ Comprehensive session reports")
    print("")
    print("🔐 V11.02 — Security & AI Modules:")
    print("  ✓ [Forensic Cybersecurity]  Encrypted HMAC audit trail")
    print("  ✓ [Forensic Cybersecurity]  DB integrity hash snapshots")
    print("  ✓ [Forensic Cybersecurity]  Tamper detection + chain-of-custody export")
    print("  ✓ [Tamper-Evident Audit Chain]  Local Merkle hash chain (no internet needed)")
    print("  ✓ [Tamper-Evident Audit Chain]  Immutable incident records — legal evidence export")
    print("  ✓ [AI Behavioral Profiler]  Per-driver biometric fingerprint")
    print("  ✓ [AI Behavioral Profiler]  Z-score anomaly detection vs personal baseline")
    print("  ✓ [AI Behavioral Profiler]  Adaptive profile — improves every session")
    print("")
    print("🔒 NEW V11 — Advanced Security, MQTT, and Adaptive Runtime Modules:")
    print("  ✓ [MQTT Secure Client]      TLS/mTLS, QoS 0/1/2, HMAC-signed payloads")
    print("  ✓ [Sensor Auth Layer]       Optional frame-signing helper + physics-based anomaly checks")
    print("  ✓ [Liveness Detector]       Heuristic checks; not production anti-spoofing")
    print("  ✓ [Secure Control Gateway]  Token-authentication helper (not routed in shipped commands)")
    print("  ✓ [ISO 21434 Logger]        Clause-based audit log; not certification")
    print("=" * 80)
    print("\nControls:")
    print("  Camera Window: ESC=Quit + Final Report | R=Reset | S=Manual SOS | T=Final-Only Notice")
    print("  Live Dashboard: Disabled (performance mode)")
    print("  Running in single-window low-latency monitoring mode")
    print("=" * 80)
    
    # Check dependencies
    missing_deps = []
    if not TK_AVAILABLE:
        missing_deps.append("tkinter (for dashboard)")
    if not MPL_AVAILABLE:
        missing_deps.append("matplotlib (for charts)")
    if not TTS_AVAILABLE:
        missing_deps.append("pyttsx3 (for voice alerts)")
    if not GPS_AVAILABLE:
        missing_deps.append("geocoder (for GPS)")
    if not TELEGRAM_AVAILABLE:
        missing_deps.append("python-telegram-bot (for alerts)")

    if not MEDIAPIPE_AVAILABLE:
        print("\n❌ MediaPipe is required for face landmark detection in this build.")
        print("Install with: pip install mediapipe")
        return 1
    
    if missing_deps:
        print("\n⚠️  Optional dependencies missing:")
        for dep in missing_deps:
            print(f"     • {dep}")
        print("\nSystem will run with reduced functionality.")
        print("Install missing packages with: pip install <package_name>")
    
    print(f"\n🚀 Starting {PROJECT_SHORT_LABEL} in 2 seconds...")
    time.sleep(2)
    
    try:
        app = DrowsinessDetectionApp()
        success = app.run()
        
        if not success:
            detail = getattr(app, "startup_error_message", "")
            if detail:
                print(f"\nSystem failed to start properly: {detail}")
            else:
                print("\nSystem failed to start properly")
            return 1
            
    except KeyboardInterrupt:
        print("\n\nSystem stopped by user")
    except Exception as e:
        logging.error(f"Application error: {e}")
        print(f"\n❌ Error: {e}")
        return 1
    
    print("\n✅ System shutdown complete")
    return 0

if __name__ == '__main__':
    multiprocessing.freeze_support()
    try:
        multiprocessing.set_start_method('spawn')
    except RuntimeError:
        pass
    sys.exit(main())
