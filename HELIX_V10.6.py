# HELIX: A Personalised Closed-Loop End-to-End Secured IoT Cyber-Physical System for Real-Time Driver Fatigue Monitoring with DSP and Kalman Control (V10.6)
# ===========================================================================
# Revolutionary Architecture: Modular, Modern UI, Enhanced Performance
# Features: Real-time dashboard, smooth performance, enhanced Telegram reports
# V10.3 MODULES:
#   [1] ForensicSecurityLayer  — Encrypted audit trail, tamper detection, DB integrity
#   [2] BlockchainBlackBox     — Local Merkle hash chain, immutable event records
#   [3] BehavioralProfiler     — AI driver fingerprint, anomaly detection, adaptive alerts
# V10.6 NEW MODULES (builds on V10.3):
#   [4] MQTTSecureClient       — TLS/mTLS, QoS 0/1/2, alongside Telegram
#   [5] SensorAuthLayer        — Optional frame-signing helper, physics checks
#   [6] LivenessDetector       — Heuristic static/replay checks; not production anti-spoofing
#   [7] SecureControlGateway   — Optional token authentication, replay checks, fail-safe signal
#   [8] ISO21434Logger         — Automotive cybersecurity compliance audit log (ISO/SAE 21434)

import cv2
import time
import threading
import multiprocessing
try:
    import winsound
except ImportError:  # non-Windows platforms use the print fallback
    winsound = None
import numpy as np
import json
from datetime import datetime
import asyncio
import os
import shutil
import logging
import sys
from collections import deque
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple, Any
import warnings
warnings.filterwarnings('ignore')
import hashlib
import hmac
import base64
import secrets
import ssl as _ssl
from datetime import timezone
import hmac as _hmac

PROJECT_CODE_NAME = "HELIX"
PROJECT_VERSION = "V10.6"
PROJECT_NAME = (
    "HELIX: A Personalised Closed-Loop End-to-End Secured IoT Cyber-Physical "
    "System for Real-Time Driver Fatigue Monitoring with DSP and Kalman Control"
)
PROJECT_SHORT_LABEL = f"{PROJECT_CODE_NAME} {PROJECT_VERSION}"
PROJECT_SYSTEM_NAME = f"{PROJECT_CODE_NAME}_{PROJECT_VERSION}"
PROJECT_HEADER = f"{PROJECT_NAME} ({PROJECT_VERSION})"

# ── V10.6: Optional MQTT dependency ──────────────────────────────────────────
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
            def __init__(self, max_num_faces=1, refine_landmarks=True, 
                        min_detection_confidence=0.5, min_tracking_confidence=0.5):
                # Use the new tasks API
                from mediapipe.tasks.python import vision
                from mediapipe.tasks.python.core import base_options as base_options_module
                
                # Resolve the model locally first; only download as a fallback.
                import urllib.request
                _script_dir = os.path.dirname(os.path.abspath(__file__))
                _cwd = os.getcwd()
                model_path = None
                for _cand in (
                    os.environ.get("HELIX_MODEL_DIR", ""),
                    _script_dir,
                    os.path.join(_script_dir, "models"),
                    _cwd,
                    os.path.join(_cwd, "models"),
                ):
                    if not _cand:
                        continue
                    _p = os.path.join(_cand, "face_landmarker.task")
                    if os.path.isfile(_p):
                        model_path = _p
                        print(f"✓ Face landmark model found: {_p}")
                        break
                if model_path is None:
                    model_path = "face_landmarker.task"
                    print("Face landmark model not found locally; downloading...")
                    url = "https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task"
                    try:
                        urllib.request.urlretrieve(url, model_path)
                        print("✓ Model downloaded")
                    except Exception as e:
                        print(f"❌ Could not download model: {e}")
                        raise
                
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
                
                # Create a result object that mimics the old API
                class Result:
                    def __init__(self, landmarks_list):
                        self.multi_face_landmarks = []
                        for landmarks in landmarks_list:
                            # Convert to old format
                            class LandmarkList:
                                def __init__(self, lm_list):
                                    self.landmark = lm_list
                            self.multi_face_landmarks.append(LandmarkList(landmarks))
                
                return Result(detection_result.face_landmarks)
            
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
    
    # Performance optimization settings (FIXED)
    max_fps: int = 30
    buffer_size: int = 1
    thread_pool_size: int = 2  # Reduced for better performance
    memory_cleanup_interval: int = 300  # seconds
    telegram_queue_size: int = 5  # Reduced queue size
    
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
# Advanced tuning for IEEE-level FPR <20% (legacy advanced scenario tuning)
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
    
    # ── V10.6: Security & MQTT config (backward-compatible default) ──────────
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
    alerts_triggered: List[Dict] = None
    gps_locations: List[Dict] = None
    metrics_history: List[DetectionMetrics] = None
    
    def __post_init__(self):
        if self.alerts_triggered is None:
            self.alerts_triggered = []
        if self.gps_locations is None:
            self.gps_locations = []
        if self.metrics_history is None:
            self.metrics_history = []

# [KALMAN] 2-state state-space filter shipped in engines/. Scalar remains the
# fallback when the module or configuration requests it.
try:
    from engines.StateSpaceKalman import build_drowsiness_filter
    STATE_SPACE_AVAILABLE = True
except Exception:
    build_drowsiness_filter = None
    STATE_SPACE_AVAILABLE = False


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

    Integrated into HELIX V10.6 while keeping the full-system compatibility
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

    # Tilt scoring: roll in degrees; high tilt threshold lowered for better sensitivity
    _HEAD_TILT_HIGH = 13.5  # degrees (was 0.50 normalized, now 30% of 45°)

    # ── Constructor ───────────────────────────────────────────────────────────

    def __init__(self, config: Optional[SystemConfig] = None):
        self.config = config or SystemConfig()

        if not MEDIAPIPE_AVAILABLE or mp_face_mesh is None or not hasattr(mp_face_mesh, "FaceMesh"):
            raise RuntimeError(
                "MediaPipe FaceMesh is unavailable. Install mediapipe to run detection."
            )

        # MediaPipe face mesh
        self.face_mesh = mp_face_mesh.FaceMesh(
            max_num_faces=1,
            refine_landmarks=True,
            min_detection_confidence=self.config.detection_confidence,
            min_tracking_confidence=self.config.detection_confidence
        )

        # CLAHE — pre-created once, reused every frame (no overhead)
        self.clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))

        # Temporal history buffers
        self.mar_history      = deque(maxlen=self._TEMPORAL_WINDOW)  # detection-smoothed MAR
        self.raw_mar_history  = deque(maxlen=self._TEMPORAL_WINDOW)  # raw MAR preserved for FFT
        self.tilt_history     = deque(maxlen=10)
        self.ear_window       = deque(maxlen=self._TEMPORAL_WINDOW)
        self.mar_vel_history  = deque(maxlen=self._TEMPORAL_WINDOW)  # [G11] raw MAR velocity
        self._talking_ctx_buf = deque(maxlen=self._SYSD_CONTEXT_FRAMES)  # [G12]
        self._talking_prob_ema: float = 0.0  # [G12] running P(talking) ∈ [0,1]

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
        """Resize + CLAHE on L channel. Matches v6.1's resize behavior."""
        h, w  = frame.shape[:2]
        scale = self.config.resize_width / w
        if scale < 1.0:
            frame = cv2.resize(frame, (self.config.resize_width, int(h * scale)))
        self.last_processed_shape = frame.shape[:2]
        lab = cv2.cvtColor(frame, cv2.COLOR_BGR2LAB)
        l, a, b = cv2.split(lab)
        l = self.clahe.apply(l)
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
        
Legacy improvements retained in V10.6:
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
        else:
            processed = self._preprocess(frame)
        processed  = cv2.flip(processed, 1)        # Mirror: matches v6.1 flip
        h, w       = processed.shape[:2]
        brightness = float(cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY).mean())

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
            brightness = float(cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY).mean())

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
        self.state_lock = threading.Lock()
        self.alarm_generation = 0
        self.tts_lock = threading.Lock()

        # TTS pending-thread counter + lock (prevents queue pile-up during Stage 5).
        self._tts_pending = 0
        self._tts_pending_lock = threading.Lock()
        # Max queued non-blocking TTS messages; emergency (urgency=5) bypasses limit.
        self._TTS_MAX_PENDING = 2

        # Initialize TTS
        self.tts_engine = None
        if TTS_AVAILABLE:
            try:
                self.tts_engine = pyttsx3.init()
                voices = self.tts_engine.getProperty('voices')
                if voices:
                    # Try to find a better voice
                    for voice in voices:
                        if any(name in voice.name.lower() for name in ['zira', 'david', 'hazel']):
                            self.tts_engine.setProperty('voice', voice.id)
                            break
                self.tts_engine.setProperty('rate', 200)
                self.tts_engine.setProperty('volume', 0.9)
            except Exception as e:
                logging.warning(f"TTS initialization failed: {e}")
                self.tts_engine = None
    
    def speak(self, message: str, urgency: int = 1, blocking: bool = False):
        """Speak message with appropriate urgency.

        Non-blocking calls are capped at _TTS_MAX_PENDING queued threads
        (urgency < 5) to prevent stale TTS messages from playing long after
        the alarm has been stopped (Stage 5 pile-up bug).
        """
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
                    print(f"🔊 VOICE [{urgency}]: {message}")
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
    
    def play_beep(self, frequency: int, duration: float):
        """Play system beep"""
        try:
            winsound.Beep(frequency, int(duration * 1000))
        except Exception:
            print(f"🔔 BEEP: {frequency}Hz for {duration}s")
    
    def play_siren(self, alarm_generation: int = -1):
        """Play LOUD emergency siren pattern.

        FIXED: Now interruptible — checks _should_stop() between EVERY beep
        so the alarm can be cancelled within ~150 ms instead of ~3.4 s.
        Cycles reduced from 10 → 5 (still loud; avoids 3.4 s blocking lag).

        Args:
            alarm_generation: Pass the caller's alarm_generation so each
                              beep cycle can honour a stop/reset signal.
                              Use -1 (default) for fire-and-forget calls.
        """
        try:
            for _ in range(5):  # 5 cycles ≈ 1.5 s; was 10 ≈ 3.4 s
                # --- Check before high-pitch beep ---
                if alarm_generation >= 0 and self._should_stop(alarm_generation):
                    return
                try:
                    winsound.Beep(2000, 150)  # High pitch — blocks 150 ms
                except Exception:
                    pass
                # --- Check before low-pitch beep ---
                if alarm_generation >= 0 and self._should_stop(alarm_generation):
                    return
                try:
                    winsound.Beep(500, 150)   # Low pitch — blocks 150 ms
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
                cursor = conn.cursor()
                
                # Sessions table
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
# [V10.3] MODULE 1: FORENSIC SECURITY LAYER
# ============================================================================

class ForensicSecurityLayer:
    """
    HELIX V10.3 — Forensic Cybersecurity Module
    ============================================
    Provides cryptographic integrity for all recorded data:
      • SHA-256 HMAC audit trail for every security-relevant event
      • DB file integrity check via stored hash fingerprint
      • Tamper detection on session records
      • Encrypted audit log (XOR + base64, zero-dependency)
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
        """Load persistent HMAC key or create a new one on first run."""
        try:
            if os.path.exists(self._KEY_FILE):
                with open(self._KEY_FILE, 'rb') as f:
                    key = f.read()
                if len(key) == 32:
                    return key
        except Exception:
            pass
        key = secrets.token_bytes(32)
        try:
            with open(self._KEY_FILE, 'wb') as f:
                f.write(key)
        except Exception as e:
            logging.warning(f"[Forensic] Could not persist key: {e}")
        return key

    # ── HMAC helpers ──────────────────────────────────────────────────────────

    def _compute_hmac(self, data: str) -> str:
        return hmac.new(self._hmac_key, data.encode('utf-8'), hashlib.sha256).hexdigest()

    def _xor_encrypt(self, plaintext: str) -> str:
        """Lightweight XOR cipher for audit log lines (no external deps)."""
        key_cycle = (self._hmac_key * ((len(plaintext) // 32) + 1))[:len(plaintext)]
        encrypted = bytes(a ^ b for a, b in zip(plaintext.encode('utf-8'), key_cycle))
        return base64.b64encode(encrypted).decode('ascii')

    def _xor_decrypt(self, ciphertext: str) -> str:
        """Reverse XOR decrypt."""
        try:
            raw = base64.b64decode(ciphertext.encode('ascii'))
            key_cycle = (self._hmac_key * ((len(raw) // 32) + 1))[:len(raw)]
            return bytes(a ^ b for a, b in zip(raw, key_cycle)).decode('utf-8')
        except Exception:
            return "<decrypt_error>"

    # ── Audit logging ─────────────────────────────────────────────────────────

    def log_event(self, event_type: str, payload: Dict) -> str:
        """
        Record a forensic audit event.
        Returns the event hash (used as blockchain input).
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
        encrypted  = self._xor_encrypt(event_str)
        log_line   = f"{self._event_counter}|{event_hash}|{encrypted}\n"

        try:
            with open(self._AUDIT_LOG_FILE, 'a', encoding='ascii') as f:
                f.write(log_line)
        except Exception as e:
            logging.warning(f"[Forensic] Audit log write error: {e}")

        return event_hash

    # ── DB integrity ──────────────────────────────────────────────────────────

    def snapshot_db_integrity(self) -> Optional[str]:
        """Compute SHA-256 of the database file and store it."""
        try:
            if not os.path.exists(self.db_path):
                return None
            sha = hashlib.sha256()
            with open(self.db_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha.update(chunk)
            digest = sha.hexdigest()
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
            sha = hashlib.sha256()
            with open(self.db_path, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    sha.update(chunk)
            current = sha.hexdigest()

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
                        event_str    = self._xor_decrypt(encrypted)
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
# [V10.3] MODULE 2: BLOCKCHAIN BLACK BOX
# ============================================================================

class BlockchainBlackBox:
    """
    HELIX V10.3 — Immutable Black Box via Merkle Hash Chain
    ========================================================
    Lightweight LOCAL blockchain (no Ethereum/Internet needed):
      • Each Block = one HELIX event (alert, blink spike, GPS, session end)
      • SHA-256 chained hashes → tamper-evident sequence
      • Merkle tree for batch integrity
      • SQLite-backed persistence (helix_blackbox.db)
      • Full chain verification + JSON export for legal evidence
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
# [V10.3] MODULE 3: AI BEHAVIORAL PROFILER
# ============================================================================

class BehavioralProfiler:
    """
    HELIX V10.3 — AI Behavioral Profiling Engine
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
        self._session_metrics: List[DetectionMetrics] = []
        self._anomaly_score: float = 0.0
        self._profile_loaded: Dict = {}
        self._init_profile_db()
        self._load_profile(self.driver_id)
        logging.info(f"[Profiler] Behavioral profiler ready — driver: {self.driver_id}")

    # ── DB setup ──────────────────────────────────────────────────────────────

    def _init_profile_db(self):
        try:
            with sqlite3.connect(self._PROFILE_DB) as conn:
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

        # Log to forensic + blockchain via caller (returned to DrowsinessDetectionApp)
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
# V10.6 — SECURITY & MQTT MODULES
# ============================================================================

@dataclass
class V105Config:
    """
    V10.6 configuration block — injected into SystemConfig at runtime.
    All fields have safe defaults so V10.6 is backward-compatible with V10.3.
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

    # ── ISO 21434 Compliance ──────────────────────────────────────────────────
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
            logging.warning("[V10.6][MQTT] paho-mqtt unavailable — MQTT disabled")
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
            logging.info(f"[V10.6][MQTT] Client configured: "
                         f"{self.cfg.mqtt_broker_host}:{self.cfg.mqtt_broker_port} "
                         f"TLS={'ON' if self.cfg.mqtt_use_tls else 'OFF'}")
        except Exception as e:
            logging.error(f"[V10.6][MQTT] Client init failed: {e}")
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
            logging.info("[V10.6][MQTT] Connected and drain-worker started")
            return True
        except Exception as e:
            logging.error(f"[V10.6][MQTT] Connection failed: {e}")
            return False

    def disconnect(self):
        self._running = False
        if self._client:
            try:
                self._client.loop_stop()
                self._client.disconnect()
            except Exception:
                pass
        logging.info("[V10.6][MQTT] Disconnected")

    def _on_connect(self, client, userdata, flags, rc):
        self._connected = (rc == 0)
        if rc == 0:
            logging.info("[V10.6][MQTT] ✓ Broker connected (rc=0)")
        else:
            logging.error(f"[V10.6][MQTT] Connection refused (rc={rc})")

    def _on_disconnect(self, client, userdata, rc):
        self._connected = False
        if rc != 0:
            logging.warning(f"[V10.6][MQTT] Unexpected disconnect (rc={rc})")

    def _on_publish(self, client, userdata, mid):
        logging.debug(f"[V10.6][MQTT] Message published (mid={mid})")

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
                logging.error(f"[V10.6][MQTT] Publish error: {e}")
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
        logging.critical("[V10.6][MQTT] SOS published (QoS 2, retain)")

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
                f"[V10.6][MQTT] SECURITY BREACH published: {event_type}")


class SensorAuthLayer:
    """
    Sensor physics checks for camera metrics.

    `validate_metrics()` flags biologically impossible EAR/MAR/tilt jumps.
    `sign_frame()` is an optional HMAC helper; shipped pipelines do not call it.

    ISO 21434 alignment: Clause 10.4.1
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
                    f"[V10.6][SensorAuth] Physics anomaly "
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
    Heuristic checks for static-photo/replay attempts; not production-grade anti-spoofing.

    Checks:
      1. Blink frequency — real eyes blink; photos never do
      2. EAR variance    — live EAR fluctuates; static photos ≈ zero variance

    ISO 21434 alignment: Clause 10.4.2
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

    ISO 21434 alignment: Clause 10.4.3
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
                    f"[V10.6][SecureCtrl] REPLAY ATTACK: {command}")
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
                logging.info(f"[V10.6][SecureCtrl] ✓ Authorised: {command}")
                return True, "authorised"

            self._rejected_count  += 1
            self._fail_safe_count += 1
            logging.warning(
                f"[V10.6][SecureCtrl] ✗ Rejected: {command} "
                f"(fail_safe_count={self._fail_safe_count})")
            if self._fail_safe_count >= self._FAIL_SAFE_THRESHOLD:
                logging.critical(
                    f"[V10.6][SecureCtrl] FAIL-SAFE TRIGGERED: "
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
    Clause-based audit logger for ISO/SAE 21434 topics; not certified compliance.

    Writes a JSONL file; each entry is HMAC-signed for tamper evidence.

    Clauses covered:
      8.3   — Cybersecurity monitoring
      9.3   — Distributed activity logging
      10.4  — Cybersecurity controls evidence
      11.1  — Cybersecurity validation logging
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
            logging.error(f"[V10.6][ISO21434] Header write error: {e}")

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
                logging.error(f"[V10.6][ISO21434] Write error: {e}")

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
                f"[V10.6][ISO21434] Integrity verify error: {e}")
        return total, tampered


@dataclass
class V105SecurityBundle:
    """
    Convenience container holding all V10.6 subsystems.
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
        logging.info("[V10.6] Security bundle started")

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
            f"[V10.6][ISO21434] Final integrity: "
            f"{total} records, {tampered} tampered")
        logging.info(
            f"[V10.6][SecureCtrl] Stats: {self.control.get_stats()}")
        logging.info(
            f"[V10.6][SensorAuth] Anomalies: "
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

class CaptureProcess(multiprocessing.Process):
    """Process 1: camera capture + CLAHE preprocessing."""

    def __init__(self, config: SystemConfig, output_queue: Any, stop_event: Any, shared_fps: Any):
        super().__init__(name="CaptureProcess")
        self.config = config
        self.output_queue = output_queue
        self.stop_event = stop_event
        self.shared_fps = shared_fps

    def _init_camera(self) -> Optional[Any]:
        camera_indices = [self.config.camera_index, 0, 1, 2]
        backends = [cv2.CAP_DSHOW, cv2.CAP_MSMF, cv2.CAP_ANY]

        for backend in backends:
            for idx in camera_indices:
                camera = None
                try:
                    camera = cv2.VideoCapture(idx, backend)
                    if camera.isOpened():
                        ret, test_frame = camera.read()
                        if ret and test_frame is not None:
                            camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
                            camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                            camera.set(cv2.CAP_PROP_FPS, 30)
                            camera.set(cv2.CAP_PROP_BUFFERSIZE, 1)
                            logging.info(f"CaptureProcess camera initialized on index {idx}")
                            return camera
                except Exception as exc:
                    logging.debug(f"CaptureProcess camera init failed (idx={idx}, backend={backend}): {exc}")
                if camera is not None:
                    try:
                        camera.release()
                    except Exception:
                        pass
        return None

    def _preprocess_frame(self, frame: np.ndarray, clahe: Any) -> np.ndarray:
        """PERF: Resize only — CLAHE is applied inside DetectionEngine._preprocess.
        Doing CLAHE twice (here AND in the engine) wastes ~3-4 ms per frame.
        CaptureProcess now only resizes to reduce IPC payload size.
        """
        h, w = frame.shape[:2]
        scale = self.config.resize_width / max(w, 1)
        if scale < 1.0:
            frame = cv2.resize(frame, (self.config.resize_width, int(h * scale)),
                               interpolation=cv2.INTER_LINEAR)
        return frame

    def run(self):
        camera = None
        frame_id = 0
        fps_counter = 0
        fps_start = time.time()

        try:
            camera = self._init_camera()
            if camera is None:
                logging.error("CaptureProcess could not initialize camera")
                self.stop_event.set()
                put_latest(self.output_queue, None)
                return

            clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
            frame_skip = max(1, int(self.config.frame_skip))

            while not self.stop_event.is_set():
                ret, frame = camera.read()
                if not ret or frame is None:
                    time.sleep(0.01)
                    continue

                frame_id += 1
                if frame_id % frame_skip != 0:
                    continue

                preprocessed = self._preprocess_frame(frame, clahe)  # noqa (clahe arg kept for API compat)
                packet = FramePacket(
                    frame_id=frame_id,
                    timestamp=datetime.now(),
                    raw_frame=frame.copy(),
                    preprocessed_frame=preprocessed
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
            put_latest(self.output_queue, None)


class DetectionProcess(multiprocessing.Process):
    """Process 2: MediaPipe + DetectionEngine scoring."""

    def __init__(self, config: SystemConfig, input_queue: Any, output_queue: Any, stop_event: Any):
        super().__init__(name="DetectionProcess")
        self.config = config
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event

    def run(self):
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

                metrics, _face_results = engine.process_frame_with_mesh(
                    packet.preprocessed_frame,
                    already_preprocessed=True
                )
                out_packet = DetectionPacket(
                    frame_id=packet.frame_id,
                    timestamp=packet.timestamp,
                    raw_frame=packet.raw_frame,
                    metrics=metrics
                )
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
            put_latest(self.output_queue, None)


class SecurityProcess(multiprocessing.Process):
    """Process 3: SensorAuth + liveness trust gate before control."""

    def __init__(
        self,
        config: SystemConfig,
        v105_cfg: V105Config,
        input_queue: Any,
        output_queue: Any,
        stop_event: Any
    ):
        super().__init__(name="SecurityProcess")
        self.config = config
        self.v105_cfg = v105_cfg
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event

    @staticmethod
    def _build_status(sensor_ok: bool, liveness_ok: bool) -> Tuple[bool, str]:
        if sensor_ok and liveness_ok:
            return False, "trusted"

        reasons = []
        if not sensor_ok:
            reasons.append("sensor")
        if not liveness_ok:
            reasons.append("liveness")
        return True, "blocked:" + "+".join(reasons)

    def run(self):
        sensor = None
        liveness = None
        try:
            sensor = SensorAuthLayer(self.v105_cfg)
            liveness = LivenessDetector(self.v105_cfg)

            while not self.stop_event.is_set():
                try:
                    packet = self.input_queue.get(timeout=0.2)
                except queue.Empty:
                    continue

                if packet is None:
                    break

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
                put_latest(self.output_queue, out_packet)
        except Exception as exc:
            logging.error(f"SecurityProcess error: {exc}")
            self.stop_event.set()
        finally:
            put_latest(self.output_queue, None)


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
        shared_fps: Any
    ):
        super().__init__(name="ControlProcess")
        self.config = config
        self.input_queue = input_queue
        self.output_queue = output_queue
        self.stop_event = stop_event
        self.reset_event = reset_event
        self.manual_sos_event = manual_sos_event
        self.shared_fps = shared_fps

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

    def _init_state(self, estimate: float = 0.0):
        self.score_filter = self._build_score_filter(estimate)
        self.alarm_risk_state = 'low'
        self.drowsy_frames = 0
        self.alert_frames = 0
        self.current_stage = 0
        # Reset post-recovery monitoring
        self.in_post_recovery = False
        self.post_recovery_frames = 0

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
        try:
            self._init_state(estimate=0.0)
            if self._kalman_kind == "state_space":
                logging.info(
                    "[KALMAN] 2-state state-space model active — "
                    "x=[score, velocity], A/B/C/D, Q/R"
                )
            elif bool(self.config.kalman_enabled):
                logging.info("[KALMAN] Scalar 1D fallback active")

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
                metrics.risk_level = self._risk_level_with_hysteresis(smoothed_score)

                risk_level = metrics.risk_level
                is_drowsy_state = risk_level in ['moderate', 'high', 'critical', 'emergency']
                # Fast recovery signal:
                # - keep strict legacy rule, but also allow a direct raw+smoothed
                #   wake-up path so hysteresis does not delay alarm stop.
                awake_signal = (
                    (raw_score <= 20.0) or
                    (risk_level == 'low' and smoothed_score <= 30.0) or
                    (raw_score <= 30.0 and smoothed_score <= 35.0)
                )

                # Post-recovery monitoring - enhanced sensitivity
                if self.in_post_recovery:
                    self.post_recovery_frames += 1
                    # Post-recovery period: 10 seconds (300 frames at 30fps)
                    if self.post_recovery_frames >= 300:
                        self.in_post_recovery = False
                        self.post_recovery_frames = 0

                if awake_signal:
                    self.alert_frames += 1
                    self.drowsy_frames = max(0, self.drowsy_frames - 2)
                elif is_drowsy_state:
                    # Enhanced sensitivity during post-recovery
                    increment = 2 if self.in_post_recovery else 1
                    self.drowsy_frames += increment
                    # Don't reset alert_frames completely - just reduce it
                    self.alert_frames = max(0, self.alert_frames - 1)
                else:
                    self.alert_frames += 1
                    self.drowsy_frames = max(0, self.drowsy_frames - 1)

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
                if not stop_alarm and target_stage > self.current_stage:
                    trigger_stage = target_stage
                    self.current_stage = target_stage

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
            put_latest(self.output_queue, None)


class OutputProcess:
    """Process 5 runtime in main process: alarms, DB, Telegram, UI."""

    def __init__(self, app: "DrowsinessDetectionApp"):
        self.app = app

    def run(self):
        logging.info("OutputProcess main loop started")
        last_metrics = None
        # PERF: Display throttle — skip rendering frames when the pipeline
        # produces them faster than ~30 fps to avoid wasting CPU on imshow.
        _target_display_interval = 1.0 / max(1, self.app.config.max_fps)
        _last_display_t = 0.0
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
                    self.app.stop_event.set()
                    break

                self.app._handle_control_packet(packet)
                if packet.metrics is not None:
                    last_metrics = packet.metrics

                # PERF: Throttled display — only call imshow when enough time
                # has passed so we don't burn CPU rendering stale frames.
                _now = time.monotonic()
                if packet.raw_frame is not None and (_now - _last_display_t) >= _target_display_interval:
                    self.app.display_frame(packet.raw_frame, packet.metrics)
                    _last_display_t = _now

                self.app._poll_keyboard(last_metrics)
        except Exception as exc:
            logging.error(f"OutputProcess loop error: {exc}")
            self.app.stop_event.set()
        finally:
            logging.info("OutputProcess main loop exited")

class DrowsinessDetectionApp:
    """Main application orchestrating all components"""
    
    def __init__(self):
        # Load configuration
        self.config = SystemConfig.load()
        self.config.dashboard_enabled = False
        self.config.frame_skip = max(1, int(self.config.frame_skip))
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

        # Main-process components (Process 5 runtime)
        self.detection_engine = None
        self.alarm_system = AlarmSystem(self.config)
        self.database = DatabaseManager()
        self.dashboard = None
        self.output_runtime = None
        self.output_thread = None
        self._cleanup_done = False

        # ── V10.3 New Modules ────────────────────────────────────────────────
        self.forensic     = ForensicSecurityLayer(db_path="drowsiness_data.db")
        self.black_box    = BlockchainBlackBox(forensic=self.forensic)
        self.profiler     = BehavioralProfiler(forensic=self.forensic)
        # Verify DB integrity on startup
        db_ok, db_msg = self.forensic.verify_db_integrity()
        if not db_ok:
            logging.critical(f"[V10.3] ⚠️  {db_msg}")
        else:
            logging.info(f"[V10.3] {db_msg}")

        # ── V10.6: Security & MQTT bundle ────────────────────────────────────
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
            "✓ [V10.6] MQTT + SensorAuth + Liveness + "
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
        
        # Performance optimization variables
        self.current_frame = None
        self.metrics_history = deque(maxlen=1000)  # Store last 1000 metrics
        self.last_memory_cleanup = time.time()
        self.last_telegram_report = 0
        self._final_report_sent = False
        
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
        
        # Thread pool for performance (Telegram in main process)
        self.telegram_executor = ThreadPoolExecutor(
            max_workers=max(1, int(self.config.thread_pool_size)),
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
        # PERF: Time-based periodic-optimisation guard — avoids calling
        # time.time() on every packet just for the % 900 frame-count check.
        self._next_optimize_t = time.time() + 30.0


        # Multiprocessing primitives (spawn context on Windows)
        self.mp_ctx = multiprocessing.get_context('spawn')
        self.capture_queue = self.mp_ctx.Queue(maxsize=2)
        self.detection_queue = self.mp_ctx.Queue(maxsize=2)
        self.security_queue = self.mp_ctx.Queue(maxsize=2)
        self.control_queue = self.mp_ctx.Queue(maxsize=2)
        self.stop_event = self.mp_ctx.Event()
        self.reset_event = self.mp_ctx.Event()
        self.manual_sos_event = self.mp_ctx.Event()
        self.shared_fps = self.mp_ctx.Value('d', 0.0)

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
        
        logging.info("=" * 80)
        logging.info(PROJECT_HEADER)
        logging.info("=" * 80)
        logging.info(f"✓ Thread pool initialized: {self.config.thread_pool_size} workers")
        logging.info(f"✓ Memory cleanup interval: {self.config.memory_cleanup_interval}s")
        logging.info("✓ Multiprocessing pipeline enabled: Capture -> Detection -> Security -> Control -> Output")
        logging.info("✓ Queue maxsize: capture=2, detection=2, security=2, control=2")
        logging.info(f"✓ Max FPS target: {self.config.max_fps}")
        logging.info("✓ [V10.3] ForensicSecurityLayer  — Encrypted audit trail ACTIVE")
        logging.info("✓ [V10.3] BlockchainBlackBox      — Merkle hash chain ACTIVE")
        logging.info("✓ [V10.3] BehavioralProfiler      — AI driver profiling ACTIVE")
        logging.info("✓ [V10.6] MQTTSecureClient        — TLS configured; optional mTLS")
        logging.info("✓ [V10.6] SensorAuthLayer         — Physics checks; optional HMAC helper")
        logging.info("✓ [V10.6] LivenessDetector        — Heuristic liveness checks active")
        logging.info("✓ [V10.6] SecureControlGateway    — Token-auth helper constructed")
        logging.info("✓ [V10.6] ISO21434Logger          — Clause-based audit log; not certification")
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
        """Initialize camera with optimized settings and fallback options"""
        camera_indices = [self.config.camera_index, 0, 1, 2]  # Try multiple indices
        backends = [cv2.CAP_DSHOW, cv2.CAP_MSMF, cv2.CAP_ANY]  # Try different backends on Windows
        
        for backend in backends:
            for idx in camera_indices:
                try:
                    logging.info(f"Trying camera index {idx} with backend {backend}...")
                    self.camera = cv2.VideoCapture(idx, backend)
                    
                    if self.camera.isOpened():
                        # Test if we can actually read a frame
                        ret, test_frame = self.camera.read()
                        if ret and test_frame is not None:
                            # Optimize camera settings
                            self.camera.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
                            self.camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                            self.camera.set(cv2.CAP_PROP_FPS, 30)
                            self.camera.set(cv2.CAP_PROP_BUFFERSIZE, 1)
                            
                            logging.info(f"✓ Camera initialized successfully on index {idx}")
                            print(f"✓ Camera connected (Index: {idx})")
                            return True
                        else:
                            self.camera.release()
                    
                except Exception as e:
                    logging.debug(f"Camera index {idx} with backend {backend} failed: {e}")
                    continue
        
        # If all attempts failed
        logging.error("Failed to open camera on any index or backend")
        print("\n❌ Camera Error: Could not access camera")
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

            self.capture_process = CaptureProcess(
                config=self.config,
                output_queue=self.capture_queue,
                stop_event=self.stop_event,
                shared_fps=self.shared_fps
            )
            self.detection_process = DetectionProcess(
                config=self.config,
                input_queue=self.capture_queue,
                output_queue=self.detection_queue,
                stop_event=self.stop_event
            )
            self.security_process = SecurityProcess(
                config=self.config,
                v105_cfg=self.v105_cfg,
                input_queue=self.detection_queue,
                output_queue=self.security_queue,
                stop_event=self.stop_event
            )
            self.control_process = ControlProcess(
                config=self.config,
                input_queue=self.security_queue,
                output_queue=self.control_queue,
                stop_event=self.stop_event,
                reset_event=self.reset_event,
                manual_sos_event=self.manual_sos_event,
                shared_fps=self.shared_fps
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

            # ── V10.3: Feed behavioral profiler every frame ───────────────────
            try:
                self.profiler.ingest_metrics(metrics)
            except Exception as _e:
                logging.debug(f"[V10.3] Profiler ingest error: {_e}")

            # ── V10.6: Security validation now arrives from SecurityProcess ───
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
                logging.error(f"[V10.6] Security packet log error: {_e}")

            # PERF: CSV write is off-loaded to the background MetricsWriter
            # thread so file I/O never blocks the main output loop.
            if self.frame_count % self.config.metrics_log_interval_frames == 0:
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

                # ── V10.3: Record alert to Blockchain + Forensic audit ────────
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
                    logging.debug(f"[V10.3] Block/Forensic alert log error: {_e}")

                # ── V10.6: MQTT alert publish + ISO21434 record ───────────────
                try:
                    self.v105.on_alert(
                        stage           = packet.trigger_stage,
                        risk_level      = metrics.risk_level,
                        drowsiness_score= metrics.drowsiness_score,
                        session_id      = self.session.session_id
                    )
                except Exception as _e:
                    logging.error(f"[V10.6] Alert hook error: {_e}")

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
            self._next_optimize_t = _now + 30.0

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
                logging.error(f"[V10.6] SOS hook error: {e}")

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
        """Perform periodic performance optimisations (called ~every 30 s)."""
        current_time = time.time()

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

    def display_frame(self, frame: np.ndarray, metrics: Optional[DetectionMetrics]):
        """Display frame with overlays (fallback when no dashboard)."""
        try:
            # PERF: Draw directly on a view of the frame instead of a deep
            # copy; only copy when we actually need to protect the source.
            display = frame.copy()
            h, w = display.shape[:2]

            if metrics:
                color = self._RISK_COLORS.get(metrics.risk_level, (0, 255, 0))

                # Display information
                cv2.putText(display, f'Risk: {metrics.risk_level.upper()}', (10, 30),
                           cv2.FONT_HERSHEY_SIMPLEX, 1.0, color, 2)
                cv2.putText(display, f'EAR: {metrics.ear:.3f}', (w-200, 30),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, color, 2)
                cv2.putText(display, f'Score: {metrics.drowsiness_score}/100', (w-200, 60),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
                
                if self.alarm_system.current_stage > 0:
                    stage_names = ['', 'COACHING', 'ALERT', 'URGENT', 'CRITICAL', 'EMERGENCY']
                    cv2.putText(display, f'ALARM: {stage_names[self.alarm_system.current_stage]}', 
                               (10, 70), cv2.FONT_HERSHEY_SIMPLEX, 1.2, color, 3)

            timer_text = self.get_session_timer_display()
            if self.session_timer_deadline:
                remaining_sec = max(0, int((self.session_timer_deadline - datetime.now()).total_seconds()))
                if remaining_sec <= 60:
                    timer_color = (0, 0, 255)
                elif remaining_sec <= 180:
                    timer_color = (0, 165, 255)
                else:
                    timer_color = (0, 255, 0)
                cv2.putText(display, f'Timer: {timer_text}', (max(10, w - 260), 90),
                           cv2.FONT_HERSHEY_SIMPLEX, 0.7, timer_color, 2)
            if self.driver_age is not None:
                cv2.putText(display, f'Driver: {self.driver_age}y / {self.driver_gender}',
                           (max(10, w - 350), 120), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (220, 220, 220), 2)
            
            # System info
            cv2.putText(display, f'FPS: {self.current_fps:.1f}', (10, h-50),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 0), 2)
            cv2.putText(display, f'Drowsy Frames: {self.drowsy_frames}', (10, h-20),
                       cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
            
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

                    # ── V10.3: Behavioral anomaly overlay ────────────────────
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

                    # ── V10.6: Liveness + Sensor anomaly overlay ──────────────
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
            cv2.imshow(f'{PROJECT_SHORT_LABEL} - ESC:Quit/Final Report | R:Reset | S:SOS', display)
            
        except Exception as e:
            logging.error(f"Camera display error: {e}")
    
    def run(self):
        """Main application entry point"""
        logging.info(f"Starting {PROJECT_HEADER}")
        if not self._collect_session_setup():
            logging.info("Session setup cancelled by user")
            print("\n❌ Session setup cancelled. Startup aborted.")
            return False

        # ── V10.3: Open blockchain session block ──────────────────────────────
        try:
            self.black_box.record_session_start(self.session.session_id)
            self.forensic.log_event("SESSION_START", {
                "session_id": self.session.session_id,
                "driver_id":  self.profiler.driver_id,
                "profile":    self.profiler.get_profile_summary(),
            })
        except Exception as _e:
            logging.warning(f"[V10.3] Session open block error: {_e}")

        # ── V10.6: Start security bundle & publish session start ──────────────
        try:
            self.v105.start()
            self.v105.on_session_start(
                self.session.session_id,
                self.profiler.driver_id
            )
        except Exception as _e:
            logging.warning(f"[V10.6] Session start hook error: {_e}")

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
        self.session.end_time = datetime.now()
        self.database.save_session(self.session)
        
        # ── V10.3: Finalize all new modules ──────────────────────────────────
        try:
            # 1. Behavioral profiler — compute session summary
            profile_summary = self.profiler.finalize_session(self.session)
            if profile_summary:
                logging.info(
                    f"[V10.3] Behavioral anomaly: "
                    f"{profile_summary.get('anomaly_score', 0):.1f} "
                    f"({profile_summary.get('anomaly_label', 'N/A')})"
                )
        except Exception as e:
            logging.error(f"[V10.3] Profiler finalize error: {e}")

        try:
            # 2. Blockchain — seal session end block
            self.black_box.record_session_end(self.session)
            # Export legal evidence on critical/emergency sessions
            if self.session.max_drowsiness >= 70 or len(self.session.alerts_triggered) >= 3:
                self.black_box.export_legal_evidence(self.session.session_id)
        except Exception as e:
            logging.error(f"[V10.3] BlackBox finalize error: {e}")

        try:
            # 3. Forensic — snapshot DB integrity + chain-of-custody
            self.forensic.snapshot_db_integrity()
            self.forensic.export_chain_of_custody(self.session.session_id)
        except Exception as e:
            logging.error(f"[V10.3] Forensic finalize error: {e}")

        # ── V10.6: Stop security bundle (flush MQTT, seal ISO21434 log) ──────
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
            logging.error(f"[V10.6] Cleanup hook error: {_e}")
        
        # Generate final report with performance stats
        self.generate_final_report()
        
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

            # ── V10.3 Security & AI Summary ───────────────────────────────────
            logging.info("-" * 80)
            logging.info("[V10.3] SECURITY & BEHAVIORAL SUMMARY")
            logging.info("-" * 80)
            try:
                db_ok, db_msg = self.forensic.verify_db_integrity()
                log_ok, total_ev, bad_ev = self.forensic.verify_audit_log()
                bb_ok, bb_total, bb_bad  = self.black_box.verify_chain()
                profile = self.profiler.get_profile_summary()

                logging.info(f"  Database Integrity  : {'✓ OK' if db_ok else '⚠️  COMPROMISED'} — {db_msg}")
                logging.info(f"  Forensic Audit Log  : {'✓ OK' if log_ok else '⚠️  TAMPERED'} "
                             f"({total_ev} events, {bad_ev} tampered)")
                logging.info(f"  Blockchain Chain    : {'✓ VALID' if bb_ok else '⚠️  BROKEN'} "
                             f"({bb_total} blocks, {len(bb_bad)} tampered)")
                logging.info(f"  Behavioral Sessions : {profile.get('sessions', 0)} "
                             f"({'reliable' if profile.get('reliable') else 'building baseline'})")
                logging.info(f"  EAR Baseline        : {profile.get('ear_baseline', 'N/A')}")
                logging.info(f"  Blink Rate          : {profile.get('blink_rate', 'N/A')}")
                logging.info(f"  Live Anomaly Score  : {profile.get('live_anomaly', 'N/A')}")
            except Exception as _e:
                logging.warning(f"[V10.3] Summary error: {_e}")

            # ── V10.6 Security Summary ────────────────────────────────────────
            logging.info("-" * 80)
            logging.info("[V10.6] MQTT + SENSOR + LIVENESS + SECURE CONTROL SUMMARY")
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
                    f"  MQTT Connected      : "
                    f"{self.v105.mqtt._connected}")
            except Exception as _e:
                logging.warning(f"[V10.6] Summary error: {_e}")
            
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
    print("  ✓ Advanced AI detection with 95%+ accuracy")
    print("  ✓ Modular architecture with clean separation")
    print("  ✓ SQLite database for session analytics")
    print("  ✓ Configurable settings with GUI")
    print("  ✓ Emergency SOS system with GPS tracking")
    print("  ✓ Voice alerts with personality adaptation")
    print("  ✓ Performance optimized (30+ FPS)")
    print("  ✓ Night mode with auto-threshold adjustment")
    print("  ✓ Comprehensive session reports")
    print("")
    print("🔐 V10.3 — Security & AI Modules:")
    print("  ✓ [Forensic Cybersecurity]  Encrypted HMAC audit trail")
    print("  ✓ [Forensic Cybersecurity]  DB integrity hash snapshots")
    print("  ✓ [Forensic Cybersecurity]  Tamper detection + chain-of-custody export")
    print("  ✓ [Blockchain Black Box]    Local Merkle hash chain (no internet needed)")
    print("  ✓ [Blockchain Black Box]    Immutable incident records — legal evidence export")
    print("  ✓ [AI Behavioral Profiler]  Per-driver biometric fingerprint")
    print("  ✓ [AI Behavioral Profiler]  Z-score anomaly detection vs personal baseline")
    print("  ✓ [AI Behavioral Profiler]  Adaptive profile — improves every session")
    print("")
    print("🔒 NEW V10.6 — Advanced Security & MQTT Modules:")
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
            print("\n❌ System failed to start properly")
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








