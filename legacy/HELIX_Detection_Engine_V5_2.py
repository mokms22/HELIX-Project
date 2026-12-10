"""
HELIX Detection Engine V5.2

Standalone detection engine aligned with the integrated detection engine used in:
  - HELIX_V10.1.py
  - HELIX_V10.1_Experimental.py
  - HELIX_V10.1_Academic.py

Changes from V4 → V5:
  [FIX-1]  tilt_history maxlen corrected: 10 → 30 (sustained-tilt penalty now works).
  [FIX-2]  Calibration logic de-duplicated into _apply_calibration_arrays() helper.
  [FIX-3]  cv2.flip() is now optional via DetectorConfig.flip_frame (default True).
  [FIX-4]  _online_update() now adapts baseline_mar in addition to baseline_ear.
  [FIX-5]  DetectionMetrics.stage removed (was always 0, never used).
  [NEW-1]  MPEG-inspired Idle-Skip: frames with no significant pixel change skip
           MediaPipe entirely. Safe-guard: forced full processing after
           config.max_skip_frames consecutive skips.

Changes from V5 → V5.1:
  [FIX-6]  Reflex-closure suppression (sneeze / cough guard).
           Previously, any eye closure >= 12 consecutive frames triggered an
           Emergency floor (ds = 85) even if caused by an involuntary reflex
           (sneeze, cough, nose-pinch).  The new _is_reflex_closure() method
           detects the simultaneous wide-mouth + closed-eye pattern that
           characterises a reflex and suppresses the Emergency floor, capping
           the drowsiness score at _SNEEZE_SCORE_CAP (45) instead.
           After the reflex ends a _SNEEZE_COOLDOWN_SEC grace period prevents
           the normal temporal window from carrying the transient closure into
           the next score cycle.

Changes from V5.1 → V5.2:
  [FIX-7]  Eliminated redundant BGR→Gray conversion in process_frame_with_mesh()
           and extract_calibration_samples().  Previously, cv2.cvtColor(...GRAY)
           was called twice per processed frame: once for brightness and once for
           the Idle-Skip diff.  Now a single conversion is shared between both
           consumers, saving ~1 ms per frame at 480×360.
  [FIX-8]  Shape-guard added to _has_significant_change().  If the incoming gray
           frame has a different spatial size from _prev_gray (e.g. the caller
           switched video sources or resize_width was changed at runtime), the
           stale reference is discarded and the frame is treated as a forced full-
           processing frame instead of crashing inside cv2.absdiff().
  [FIX-9]  max_skip_frames default lowered: 15 → 10.  At 30 fps this halves the
           maximum staleness window from ~500 ms to ~333 ms, reducing the risk of
           returning an outdated DetectionMetrics while the driver is motionless
           and drowsy.  Users who need the original behaviour can restore it via
           DetectorConfig(max_skip_frames=15).
  [FIX-10] Documented the frame_skip × Idle-Skip interaction in DetectorConfig and
           process_frame_with_mesh().  Both mechanisms are independent layers of
           frame-dropping; the effective skip rate is their product in the worst
           case.  The __main__ webcam demo now sets frame_skip=1 (default) so the
           only active skip mechanism is Idle-Skip, avoiding unintended stacking.
"""

from __future__ import annotations

import os
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import cv2
import mediapipe as mp
import numpy as np


# ---------------------------------------------------------------------------
# MediaPipe compatibility
# ---------------------------------------------------------------------------

def _resolve_face_landmarker_model_path() -> str:
    """Find the bundled MediaPipe Tasks face-landmarker model."""
    model_filename = "face_landmarker.task"
    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidate_dirs = [
        os.environ.get("HELIX_MODEL_DIR", ""),
        script_dir,
        os.getcwd(),
    ]

    for directory in candidate_dirs:
        if not directory:
            continue
        model_path = os.path.join(directory, model_filename)
        if os.path.isfile(model_path):
            return model_path

    searched = "\n    ".join(directory for directory in candidate_dirs if directory)
    raise FileNotFoundError(
        f"\n{'=' * 60}\n"
        f"  HELIX: {model_filename} not found.\n"
        f"  Searched:\n    {searched}\n\n"
        f"  Download once from:\n"
        f"    https://storage.googleapis.com/mediapipe-models/"
        f"face_landmarker/face_landmarker/float16/1/{model_filename}\n"
        f"  Then place it next to HELIX_Detection_Engine_V5_2.py,\n"
        f"  or set HELIX_MODEL_DIR to the directory containing it.\n"
        f"{'=' * 60}"
    )


class _FaceMeshTasksCompat:
    """Expose MediaPipe Tasks FaceLandmarker through the old FaceMesh shape."""

    class _LandmarkList:
        __slots__ = ("landmark",)

        def __init__(self, landmarks):
            self.landmark = landmarks

    class _Result:
        __slots__ = ("multi_face_landmarks",)

        def __init__(self, face_landmarks, landmark_list_cls):
            self.multi_face_landmarks = [
                landmark_list_cls(landmarks) for landmarks in face_landmarks
            ]

    def __init__(
        self,
        max_num_faces: int = 1,
        refine_landmarks: bool = True,
        min_detection_confidence: float = 0.5,
        min_tracking_confidence: float = 0.5,
    ) -> None:
        from mediapipe.tasks.python import vision
        from mediapipe.tasks.python.core import base_options as base_options_module

        del refine_landmarks  # Tasks FaceLandmarker always returns the mesh landmarks.

        options = vision.FaceLandmarkerOptions(
            base_options=base_options_module.BaseOptions(
                model_asset_path=_resolve_face_landmarker_model_path()
            ),
            num_faces=max_num_faces,
            min_face_detection_confidence=min_detection_confidence,
            min_face_presence_confidence=min_detection_confidence,
            min_tracking_confidence=min_tracking_confidence,
            output_face_blendshapes=False,
            output_facial_transformation_matrixes=False,
        )
        self._landmarker = vision.FaceLandmarker.create_from_options(options)

    def process(self, rgb_image: np.ndarray) -> Optional["_FaceMeshTasksCompat._Result"]:
        mp_image = mp.Image(image_format=mp.ImageFormat.SRGB, data=rgb_image)
        result = self._landmarker.detect(mp_image)
        if not result.face_landmarks:
            return None
        return self._Result(result.face_landmarks, self._LandmarkList)

    def close(self) -> None:
        self._landmarker.close()


class _FaceMeshTasksModule:
    FaceMesh = _FaceMeshTasksCompat
    FACEMESH_CONTOURS = None
    FACEMESH_TESSELATION = None
    FACEMESH_LEFT_EYE = None
    FACEMESH_RIGHT_EYE = None


def _get_face_mesh_module():
    """Return a FaceMesh-compatible module for both legacy and Tasks MediaPipe."""
    solutions = getattr(mp, "solutions", None)
    if solutions is not None and hasattr(solutions, "face_mesh"):
        return solutions.face_mesh
    return _FaceMeshTasksModule


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class DetectorConfig:
    """Standalone config wrapper compatible with the V10.1 detection engine."""

    target_width: int = 480
    target_height: int = 360
    resize_width: Optional[int] = None
    detection_confidence: float = 0.5
    min_brightness: float = 30.0
    max_brightness: float = 240.0
    frame_skip: int = 1

    # [FIX-3] — flip is webcam-specific; disable for offline/recorded video.
    flip_frame: bool = True

    # [NEW-1] MPEG-inspired Idle-Skip parameters.
    # motion_thresh: mean absolute pixel difference that counts as "motion".
    # max_skip_frames: safety cap — force full processing after this many
    #                  consecutive skipped frames.
    #   [FIX-9]  Default lowered 15 → 10 (~333 ms at 30 fps) to reduce maximum
    #            metrics staleness.  Restore with DetectorConfig(max_skip_frames=15)
    #            if you need lower CPU usage in very static scenes.
    #
    # [FIX-10] INTERACTION WITH frame_skip:
    #   frame_skip causes the caller (e.g. __main__) to drop frames before they
    #   reach process_frame().  Idle-Skip is a second, independent layer that
    #   operates inside process_frame() on frames that did reach it.
    #   At frame_skip=N and max_skip_frames=M the worst-case gap between two
    #   full MediaPipe passes is N × (M + 1) raw camera frames.
    #   Keep frame_skip=1 (default) to rely solely on Idle-Skip.
    motion_thresh: float = 2.5
    max_skip_frames: int = 10  # [FIX-9] was 15

    def __post_init__(self) -> None:
        if self.resize_width is None:
            self.resize_width = self.target_width
        else:
            self.target_width = self.resize_width


SystemConfig = DetectorConfig


# ---------------------------------------------------------------------------
# Metrics dataclass
# ---------------------------------------------------------------------------

@dataclass
class DetectionMetrics:
    """Real-time per-frame detection metrics."""

    timestamp: datetime
    ear: float
    raw_ear: float
    mouth_ratio: float
    head_stability: float
    brightness: float
    drowsiness_score: int
    raw_score: float
    # [FIX-5] stage field removed — was always 0 and never consumed downstream.
    risk_level: str
    confidence: float
    blink_count: int = 0
    yawn_count: int = 0
    raw_head_tilt: float = 0.0
    raw_mouth_ratio: float = 0.0


# ---------------------------------------------------------------------------
# Detection Engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """
    HELIX Detection Engine V5.2

    The underlying logic is aligned with the integrated V10.1 detection engine.
    V5   adds MPEG-inspired Idle-Skip and fixes four bugs found during V4 review.
    V5.1 adds reflex-closure (sneeze/cough) suppression.
    V5.2 fixes the double BGR→Gray conversion (FIX-7), adds a shape-guard for
         Idle-Skip (FIX-8), lowers max_skip_frames default 15→10 (FIX-9), and
         documents the frame_skip × Idle-Skip interaction (FIX-10).
    """

    _LEFT_EYE  = [362, 385, 387, 263, 373, 380]
    _RIGHT_EYE = [33,  160, 158, 133, 153, 144]

    _MOUTH_TOP    = [13, 82, 312]
    _MOUTH_BOTTOM = [14, 87, 317]
    _MOUTH_LEFT   = 61
    _MOUTH_RIGHT  = 291

    _CALIB_DURATION_SEC = 5.0
    _CALIB_MIN_FRAMES   = 30
    _CALIB_MAX_FRAMES   = 150

    _EAR_THRESH_MIN = 0.15   # fully closed eye lower bound
    _EAR_THRESH_MAX = 0.22   # upper onset bound for drowsy eye state
    _MAR_THRESH_MIN = 0.45   # minimum yawn-opening threshold
    _MAR_THRESH_MAX = 0.75   # wide yawn upper ceiling

    _EAR_IQR_K         = 1.5
    _MAR_IQR_K_THRESH  = 2.0
    _MAR_IQR_K_PEAK    = 3.5

    _FALLBACK_EAR = 0.20
    _FALLBACK_MAR = 0.50

    _EMA_WINDOW        = 5
    _MAR_DET_EMA_ALPHA = 0.22

    _TEMPORAL_WINDOW = 90

    # [FIX-1] tilt_history maxlen raised to 30 so sustained-tilt penalty fires.
    _TILT_HISTORY_LEN = 30

    _YAWN_MIN_OPEN_SEC         = 1.0
    _YAWN_MAX_OSCILLATION_RATE = 0.5

    _SYSD_YAWN_BAND_HZ    = (0.0, 0.8)
    _SYSD_SPEECH_BAND_HZ  = (2.0, 8.0)
    _SYSD_MIN_FFT_FRAMES  = 30
    _SYSD_CONTEXT_FRAMES  = 150
    _SYSD_TALKING_THRESH  = 0.65
    _SYSD_CONTEXT_ALPHA   = 0.10
    _SYSD_KURT_YAWN_MIN   = 1.0

    _MAX_ROLL_COMPENSATION = 0.5

    _UPDATE_INTERVAL_FRAMES = 300
    _UPDATE_ALERT_MARGIN    = 0.15
    _UPDATE_LEARNING_RATE   = 0.05

    _W_PROLONGED = 0.30
    _W_CLOSURE   = 0.25
    _W_YAWN      = 0.22
    _W_EAR_DROP  = 0.10
    _W_TILT      = 0.13

    _PROLONGED_CLOSURE_FRAMES = 12
    _DROWSY_CLOSURE_RATIO     = 0.15

    _EMERGENCY_EAR_RATIO  = 0.60
    _EAR_DROP_ALERT_RATIO = 0.90
    _HEAD_TILT_HIGH       = 13.5

    # [FIX-6] Reflex-closure suppression (sneeze / cough guard).
    # A reflex is identified when the mouth is wide open (mar > mar_thresh)
    # while the eyes are simultaneously closed — the involuntary pattern of a
    # sneeze or cough.  The window [MIN, MAX] frames distinguishes a reflex
    # from a true prolonged closure (drowsiness).
    _SNEEZE_MIN_FRAMES   = 8    # shortest closure that can be a reflex
    _SNEEZE_MAX_FRAMES   = 25   # beyond this we treat it as real drowsiness
    _SNEEZE_SCORE_CAP    = 45   # max ds during a confirmed reflex event
    _SNEEZE_COOLDOWN_SEC = 3.0  # grace period after reflex ends

    # ------------------------------------------------------------------
    def __init__(self, config: Optional[SystemConfig] = None) -> None:
        self.config = config or SystemConfig()

        mp_face_mesh = _get_face_mesh_module()
        self.face_mesh = mp_face_mesh.FaceMesh(
            max_num_faces=1,
            refine_landmarks=True,
            min_detection_confidence=self.config.detection_confidence,
            min_tracking_confidence=self.config.detection_confidence,
        )

        self.clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))

        self.mar_history      = deque(maxlen=self._TEMPORAL_WINDOW)
        self.raw_mar_history  = deque(maxlen=self._TEMPORAL_WINDOW)
        # [FIX-1] was maxlen=10 — sustained-tilt check (len >= 30) never fired.
        self.tilt_history     = deque(maxlen=self._TILT_HISTORY_LEN)
        self.ear_window       = deque(maxlen=self._TEMPORAL_WINDOW)
        self.mar_vel_history  = deque(maxlen=self._TEMPORAL_WINDOW)
        self._talking_ctx_buf = deque(maxlen=self._SYSD_CONTEXT_FRAMES)
        self._talking_prob_ema = 0.0

        self._ear_ema: Optional[float] = None
        self._ear_ema_alpha = 2.0 / (self._EMA_WINDOW + 1)
        self._mar_ema: Optional[float] = None
        self._mar_ema_alpha = self._MAR_DET_EMA_ALPHA

        self._calib_start           = time.time()
        self._calib_ears:   List[float] = []
        self._calib_mars:   List[float] = []
        self._calib_pitches: List[float] = []
        self._external_calibration  = False
        self.calibrated             = False
        self.baseline_ear:  Optional[float] = None
        self.baseline_mar:  Optional[float] = None
        self._ear_iqr:      Optional[float] = None
        self._mar_iqr:      Optional[float] = None
        self._neutral_pitch = 0.5

        self.ear_thresh      = self._FALLBACK_EAR
        self.mar_thresh      = self._FALLBACK_MAR
        self.mar_peak_thresh = self._FALLBACK_MAR * 2.5

        self.frame_count        = 0
        self.consecutive_closed = 0
        self.last_blink_state   = False
        self.last_yawn_state    = False
        self._yawn_open_start:  Optional[float] = None
        self._prev_mar:         Optional[float] = None
        self.video_fps = 30.0

        self.last_processed_shape: Optional[Tuple[int, int]] = None

        # [NEW-1] MPEG-inspired Idle-Skip state.
        self._prev_gray:      Optional[np.ndarray] = None   # grayscale of last processed frame
        self._skipped_frames: int = 0                        # consecutive skipped frames counter
        self._last_metrics:   Optional[DetectionMetrics] = None  # cached result for skipped frames

        # [FIX-6] Reflex-closure suppression state.
        self._reflex_active:        bool  = False   # True while a sneeze/cough is in progress
        self._reflex_cooldown_until: float = 0.0    # suppress score boost until this timestamp

    # ------------------------------------------------------------------
    # Pre-processing
    # ------------------------------------------------------------------

    def _preprocess(self, frame: np.ndarray) -> np.ndarray:
        """Resize and apply CLAHE on the L channel."""
        h, w = frame.shape[:2]
        scale = self.config.resize_width / w
        if scale < 1.0:
            frame = cv2.resize(frame, (self.config.resize_width, int(h * scale)))
        self.last_processed_shape = frame.shape[:2]
        lab = cv2.cvtColor(frame, cv2.COLOR_BGR2LAB)
        l_channel, a_channel, b_channel = cv2.split(lab)
        l_channel = self.clahe.apply(l_channel)
        return cv2.cvtColor(
            cv2.merge((l_channel, a_channel, b_channel)),
            cv2.COLOR_LAB2BGR,
        )

    # ------------------------------------------------------------------
    # [NEW-1] MPEG-inspired Idle-Skip
    # ------------------------------------------------------------------

    def _has_significant_change(self, gray: np.ndarray) -> bool:
        """
        Return True if the current frame differs enough from the last processed
        frame to warrant a full MediaPipe pass.

        In a vehicle the background is nearly static, so any pixel change above
        motion_thresh originates from the driver's face/head — exactly the signal
        HELIX needs to track.
        """
        if self._prev_gray is None:
            return True  # first frame always processed

        # [FIX-8] Shape guard: if frame dimensions changed (e.g. the caller
        # switched video sources or resize_width was modified at runtime),
        # discard the stale reference and force a full processing pass instead
        # of crashing or producing a meaningless diff inside cv2.absdiff().
        if self._prev_gray.shape != gray.shape:
            self._prev_gray = None
            return True

        # Force processing after max_skip_frames consecutive skips (safety cap).
        if self._skipped_frames >= self.config.max_skip_frames:
            return True

        diff = cv2.absdiff(self._prev_gray, gray)
        return float(diff.mean()) > self.config.motion_thresh

    # ------------------------------------------------------------------
    # Feature extraction helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ear_single(lm, idxs: List[int], w: int, h: int) -> float:
        """Compute 6-point EAR for one eye."""
        pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h] for i in idxs],
            dtype=np.float32,
        )
        v1 = np.linalg.norm(pts[1] - pts[5])
        v2 = np.linalg.norm(pts[2] - pts[4])
        hz = np.linalg.norm(pts[0] - pts[3])
        return float((v1 + v2) / (2.0 * hz)) if hz > 1e-6 else 0.0

    @staticmethod
    def _ema_series(values: np.ndarray, alpha: float) -> np.ndarray:
        """Apply EMA to a full series."""
        arr = np.asarray(values, dtype=np.float32)
        if arr.size == 0:
            return arr
        out = np.empty_like(arr, dtype=np.float32)
        out[0] = arr[0]
        for idx in range(1, arr.size):
            out[idx] = alpha * arr[idx] + (1.0 - alpha) * out[idx - 1]
        return out

    def _extract_features(
        self, lm, w: int, h: int
    ) -> Tuple[float, float, float, float]:
        """Extract compensated EAR, MAR, roll tilt in degrees, and pitch proxy."""
        ear_raw = (
            self._ear_single(lm, self._LEFT_EYE,  w, h)
            + self._ear_single(lm, self._RIGHT_EYE, w, h)
        ) / 2.0

        left_eye, right_eye = lm.landmark[33], lm.landmark[263]
        roll_rad  = np.arctan2(
            (right_eye.y - left_eye.y) * h,
            (right_eye.x - left_eye.x) * w,
        )
        roll_deg  = float(np.degrees(roll_rad))
        cos_roll  = max(np.cos(roll_rad), self._MAX_ROLL_COMPENSATION)
        ear_comp  = float(ear_raw / cos_roll)
        roll_tilt = abs(roll_deg)

        top_pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h] for i in self._MOUTH_TOP],
            dtype=np.float32,
        )
        bot_pts = np.array(
            [[lm.landmark[i].x * w, lm.landmark[i].y * h] for i in self._MOUTH_BOTTOM],
            dtype=np.float32,
        )
        vert  = np.linalg.norm(top_pts - bot_pts, axis=1)
        horiz = abs(
            (lm.landmark[self._MOUTH_RIGHT].x - lm.landmark[self._MOUTH_LEFT].x) * w
        )
        mar = float(np.mean(vert) / horiz) if horiz > 1e-6 else 0.0

        y_top  = lm.landmark[10].y  * h
        y_bot  = lm.landmark[152].y * h
        y_nose = lm.landmark[1].y   * h
        face_h = max(y_bot - y_top, 1e-6)
        pitch  = float((y_nose - y_top) / face_h)

        return ear_comp, mar, roll_tilt, pitch

    # ------------------------------------------------------------------
    # [FIX-2] Shared calibration helper — eliminates code duplication
    # ------------------------------------------------------------------

    def _apply_calibration_arrays(
        self,
        ears_arr: np.ndarray,
        mars_arr: np.ndarray,
        pitches_arr: Optional[np.ndarray] = None,
    ) -> None:
        """
        Derive IQR-based thresholds from pre-validated arrays and write them
        to instance attributes.  Called by both _update_calibration() and
        inject_calibration() so the computation lives in exactly one place.
        """
        # Trim outliers before computing statistics.
        ear_cut   = np.percentile(ears_arr, 10)
        mar_cut   = np.percentile(mars_arr, 90)
        ears_trim = ears_arr[ears_arr >= ear_cut]
        mars_trim = mars_arr[mars_arr <= mar_cut]
        if len(ears_trim) < 10:
            ears_trim = ears_arr
        if len(mars_trim) < 10:
            mars_trim = mars_arr

        self.baseline_ear = float(np.median(ears_trim))
        self.baseline_mar = float(np.median(mars_trim))

        q25e, q75e    = np.percentile(ears_trim, [25, 75])
        q25m, q75m    = np.percentile(mars_trim, [25, 75])
        self._ear_iqr = max(float(q75e - q25e), 0.02 * self.baseline_ear)
        self._mar_iqr = max(float(q75m - q25m), 0.02 * self.baseline_mar)

        # EAR threshold.
        self.ear_thresh = float(
            np.clip(
                self.baseline_ear - self._EAR_IQR_K * self._ear_iqr,
                self._EAR_THRESH_MIN,
                self._EAR_THRESH_MAX,
            )
        )

        # MAR onset threshold.
        mar_stat       = self.baseline_mar + self._MAR_IQR_K_THRESH * self._mar_iqr
        mar_abs        = self.baseline_mar * 1.30
        self.mar_thresh = float(
            np.clip(
                max(mar_stat, mar_abs),
                self._MAR_THRESH_MIN,
                self._MAR_THRESH_MAX,
            )
        )

        # MAR peak threshold.
        peak_stat           = self.baseline_mar + self._MAR_IQR_K_PEAK * self._mar_iqr
        peak_abs            = self.baseline_mar * 2.00
        self.mar_peak_thresh = float(
            np.clip(
                max(peak_stat, peak_abs),
                self._MAR_THRESH_MIN + 0.15,
                self._MAR_THRESH_MAX,
            )
        )

        if pitches_arr is not None and len(pitches_arr) >= 10:
            self._neutral_pitch = float(np.median(pitches_arr))

        self.calibrated = True

    # ------------------------------------------------------------------
    # Calibration
    # ------------------------------------------------------------------

    def _update_calibration(
        self, ear: float, mar: float, brightness: float, pitch: float
    ) -> None:
        """Accumulate alert-state samples and derive IQR-based thresholds."""
        if self._external_calibration:
            return
        if not (self.config.min_brightness <= brightness <= self.config.max_brightness):
            return

        if len(self._calib_ears) < self._CALIB_MAX_FRAMES:
            self._calib_ears.append(ear)
            self._calib_mars.append(mar)
            self._calib_pitches.append(pitch)

        elapsed      = time.time() - self._calib_start
        sample_count = len(self._calib_ears)
        if elapsed < self._CALIB_DURATION_SEC or sample_count < self._CALIB_MIN_FRAMES:
            return

        # [FIX-2] Delegate to shared helper.
        self._apply_calibration_arrays(
            np.array(self._calib_ears,    dtype=np.float32),
            np.array(self._calib_mars,    dtype=np.float32),
            np.array(self._calib_pitches, dtype=np.float32),
        )

    def inject_calibration(
        self,
        ears:    List[float],
        mars:    List[float],
        pitches: Optional[List[float]] = None,
    ) -> bool:
        """Inject externally collected calibration data and lock thresholds."""
        if len(ears) < self._CALIB_MIN_FRAMES:
            return False

        ears_arr = np.array(ears, dtype=np.float32)
        # Apply EMA smoothing to MAR before calibration (same as V4).
        mars_arr = self._ema_series(
            np.array(mars, dtype=np.float32), self._mar_ema_alpha
        )
        pitches_arr = (
            np.array(pitches, dtype=np.float32)
            if pitches and len(pitches) >= 10
            else None
        )

        # [FIX-2] Delegate to shared helper.
        self._apply_calibration_arrays(ears_arr, mars_arr, pitches_arr)

        self._external_calibration = True
        # Release raw calibration buffers — no longer needed.
        self._calib_ears    = []
        self._calib_mars    = []
        self._calib_pitches = []
        return True

    # ------------------------------------------------------------------
    # [FIX-4] Online adaptive update — now adapts both EAR and MAR baselines
    # ------------------------------------------------------------------

    def _online_update(self, ear: float, mar: float) -> None:
        """Update baselines only when the driver is clearly inside the alert zone."""
        alert_zone = self.ear_thresh * (1.0 + self._UPDATE_ALERT_MARGIN)
        if ear > alert_zone and mar < self.mar_thresh:
            alpha = self._UPDATE_LEARNING_RATE

            # EAR baseline + threshold update.
            self.baseline_ear = (1.0 - alpha) * self.baseline_ear + alpha * ear
            if self._ear_iqr is not None:
                self.ear_thresh = float(
                    np.clip(
                        self.baseline_ear - self._EAR_IQR_K * self._ear_iqr,
                        self._EAR_THRESH_MIN,
                        self._EAR_THRESH_MAX,
                    )
                )

            # [FIX-4] MAR baseline + threshold update (was missing in V4).
            self.baseline_mar = (1.0 - alpha) * self.baseline_mar + alpha * mar
            if self._mar_iqr is not None:
                mar_stat = self.baseline_mar + self._MAR_IQR_K_THRESH * self._mar_iqr
                mar_abs  = self.baseline_mar * 1.30
                self.mar_thresh = float(
                    np.clip(
                        max(mar_stat, mar_abs),
                        self._MAR_THRESH_MIN,
                        self._MAR_THRESH_MAX,
                    )
                )

    # ------------------------------------------------------------------
    # Spectral / kurtosis helpers
    # ------------------------------------------------------------------

    def _spectral_energy_ratio(self, mar_arr: np.ndarray) -> float:
        """Return the yawn-band to total (speech+yawn) spectral energy ratio."""
        sample_count = len(mar_arr)
        if sample_count < self._SYSD_MIN_FFT_FRAMES:
            return 0.5

        fps   = max(self.video_fps, 1.0)
        freqs = np.fft.rfftfreq(sample_count, d=1.0 / fps)
        power = np.abs(np.fft.rfft(mar_arr - mar_arr.mean())) ** 2

        ylo, yhi = self._SYSD_YAWN_BAND_HZ
        slo, shi = self._SYSD_SPEECH_BAND_HZ
        e_yawn   = float(np.sum(power[(freqs >= ylo) & (freqs <= yhi)]))
        e_speech = float(np.sum(power[(freqs >= slo) & (freqs <= shi)]))
        total    = e_yawn + e_speech

        if total < 1e-12:
            return 0.5
        return float(np.clip(e_yawn / total, 0.0, 1.0))

    def _velocity_kurtosis_score(self, mar_arr: np.ndarray) -> float:
        """Return a yawn-likeness score derived from MAR velocity kurtosis."""
        if len(mar_arr) < 10:
            return 0.5

        vel = np.diff(mar_arr.astype(np.float64))
        std = float(np.std(vel))
        if std < 1e-9:
            return 0.5

        mean_v      = float(np.mean(vel))
        excess_kurt = float(np.mean(((vel - mean_v) / std) ** 4)) - 3.0
        return float(np.clip(excess_kurt / self._SYSD_KURT_YAWN_MIN, 0.0, 1.0))

    def _update_talking_context(self, mar: float) -> None:
        """Update the running speech-activity EMA from a wider MAR history."""
        self._talking_ctx_buf.append(mar)
        if len(self._talking_ctx_buf) < self._SYSD_MIN_FFT_FRAMES:
            return
        ctx_arr  = np.array(self._talking_ctx_buf, dtype=np.float32)
        ser      = self._spectral_energy_ratio(ctx_arr)
        p_talk   = float(np.clip(1.0 - ser, 0.0, 1.0))
        self._talking_prob_ema = (
            self._SYSD_CONTEXT_ALPHA * p_talk
            + (1.0 - self._SYSD_CONTEXT_ALPHA) * self._talking_prob_ema
        )

    def _talking_context_score(self) -> float:
        """Return a yawn-friendly context score from the speech-activity EMA."""
        p_talk = self._talking_prob_ema
        if p_talk >= self._SYSD_TALKING_THRESH:
            return 0.0
        return float(np.clip(1.0 - p_talk / self._SYSD_TALKING_THRESH, 0.0, 1.0))

    # ------------------------------------------------------------------
    # Yawn confidence (six-factor)
    # ------------------------------------------------------------------

    def _yawn_confidence(
        self,
        mar_det_arr: np.ndarray,
        raw_mar_arr: np.ndarray,
        peak_mar_det: float,
        now: float,
    ) -> float:
        """Compute the six-factor yawn confidence used by the V10.1 engine."""
        ref_mar    = self.baseline_mar if self.calibrated else self._FALLBACK_MAR * 0.5
        peak_range = max(self.mar_peak_thresh - ref_mar, 1e-6)
        amp_score  = float(np.clip((peak_mar_det - ref_mar) / peak_range, 0.0, 1.0))

        dur_score = 0.0
        if self._yawn_open_start is not None:
            dur_score = float(
                np.clip((now - self._yawn_open_start) / self._YAWN_MIN_OPEN_SEC, 0.0, 1.0)
            )

        primary_gate = (amp_score >= 0.5) and (dur_score >= 0.5)

        asym_score = 0.5
        if len(mar_det_arr) >= 20:
            peak_idx   = int(np.argmax(mar_det_arr))
            asym_ratio = peak_idx / max(len(mar_det_arr) - 1, 1)
            asym_score = float(np.clip(2.0 * (asym_ratio - 0.5), 0.0, 1.0))

        spectral_src = raw_mar_arr if len(raw_mar_arr) > 0 else mar_det_arr
        spec_score   = self._spectral_energy_ratio(spectral_src)

        smooth_src   = raw_mar_arr if len(raw_mar_arr) > 0 else mar_det_arr
        smooth_score = self._velocity_kurtosis_score(smooth_src)

        ctx_score = self._talking_context_score()

        if primary_gate:
            combined = float(
                np.clip(
                    0.28 * amp_score
                    + 0.24 * dur_score
                    + 0.12 * asym_score
                    + 0.18 * spec_score
                    + 0.12 * smooth_score
                    + 0.06 * ctx_score,
                    0.0,
                    1.0,
                )
            )
            if ctx_score == 0.0:
                return float(np.clip(combined, 0.0, 0.45))
            return combined

        return float(np.clip(0.45 * amp_score * dur_score, 0.0, 1.0))

    def _compute_yawn_confidence(
        self,
        mar_det_arr: np.ndarray,
        raw_mar_arr: np.ndarray,
        peak_mar_det: float,
        now: float,
    ) -> float:
        """Backward-compatible alias for older standalone code."""
        return self._yawn_confidence(mar_det_arr, raw_mar_arr, peak_mar_det, now)

    # ------------------------------------------------------------------
    # Signal quality confidence
    # ------------------------------------------------------------------

    def _compute_confidence(
        self, ear: float, tilt: float, brightness: float, pitch: float
    ) -> float:
        """Compute signal quality confidence."""
        cal = 1.0 if self.calibrated else 0.85

        b_min, b_max = self.config.min_brightness, self.config.max_brightness
        b_center     = (b_min + b_max) / 2.0
        norm_b       = abs(brightness - b_center) / ((b_max - b_min) / 2.0)
        bright       = max(0.70, 1.0 - 0.25 * float(np.clip(norm_b, 0.0, 1.0)))

        tilt_normalized = min(tilt / 45.0, 1.0)
        tilt_f          = max(0.70, 1.0 - tilt_normalized * 0.30)

        if self.calibrated and self._ear_iqr is not None:
            iqr_eff = max(self._ear_iqr, 0.005)
            dist    = abs(ear - self.ear_thresh)
            sig_f   = float(np.clip(0.70 + dist / (2.0 * iqr_eff), 0.70, 1.00))
        else:
            sig_f = 0.90

        if self.calibrated:
            pitch_dev = abs(pitch - self._neutral_pitch)
            pitch_f   = float(np.clip(1.0 - pitch_dev * 2.0, 0.70, 1.00))
        else:
            pitch_f = 0.92

        weights    = [0.30, 0.20, 0.15, 0.20, 0.15]
        factors    = [cal,  bright, tilt_f, sig_f, pitch_f]
        confidence = sum(w * f for w, f in zip(weights, factors))
        return float(np.clip(confidence, 0.0, 1.0))

    # ------------------------------------------------------------------
    # [FIX-6] Reflex-closure suppression
    # ------------------------------------------------------------------

    def _is_reflex_closure(self, mar: float, now: float) -> bool:
        """Return True when the current eye-closure pattern looks like an
        involuntary reflex (sneeze / cough) rather than drowsiness.

        Decision criteria (all must hold):
          1. Mouth is wide open  — mar exceeds the yawn-onset threshold,
             which is the hallmark of a forceful reflex, not sleepiness.
          2. Closure is in the reflex window — [_SNEEZE_MIN_FRAMES,
             _SNEEZE_MAX_FRAMES].  Below the minimum the engine cannot yet
             distinguish a blink from a reflex; above the maximum the driver
             has been unconscious long enough that we treat it as drowsiness
             regardless of mouth state.
          3. Not inside a cooldown — after a reflex ends we hold the
             suppression flag for _SNEEZE_COOLDOWN_SEC so that the temporal
             window (ear_window) full of low-EAR samples does not carry a
             false closure_ratio spike into the next scoring cycle.
        """
        mouth_wide = mar > self.mar_thresh
        in_window  = self._SNEEZE_MIN_FRAMES <= self.consecutive_closed <= self._SNEEZE_MAX_FRAMES
        in_cooldown = now < self._reflex_cooldown_until

        if mouth_wide and in_window:
            self._reflex_active = True
            return True

        if self._reflex_active and not mouth_wide:
            # Reflex just ended — start cooldown and clear flag.
            self._reflex_active        = False
            self._reflex_cooldown_until = now + self._SNEEZE_COOLDOWN_SEC

        if in_cooldown:
            return True

        return False

    # ------------------------------------------------------------------
    # Risk level
    # ------------------------------------------------------------------

    def get_risk_level(self, drowsiness_score: int) -> str:
        """Map drowsiness score to the integrated five-tier risk scale."""
        if drowsiness_score >= 85:
            return "emergency"
        if drowsiness_score >= 70:
            return "critical"
        if drowsiness_score >= 50:
            return "high"
        if drowsiness_score >= 25:
            return "moderate"
        return "low"

    def _get_risk_level(self, drowsiness_score: int) -> str:
        """Backward-compatible alias."""
        return self.get_risk_level(drowsiness_score)

    # ------------------------------------------------------------------
    # Frame processing — public API
    # ------------------------------------------------------------------

    def process_frame(self, frame: np.ndarray) -> Optional[DetectionMetrics]:
        """Process a frame and return metrics only."""
        metrics, _ = self.process_frame_with_mesh(frame)
        return metrics

    def process_frame_with_mesh(
        self,
        frame: np.ndarray,
        already_preprocessed: bool = False,
    ) -> Tuple[Optional[DetectionMetrics], Any]:
        """
        Process a frame and also return the MediaPipe face result.

        V5   change: MPEG-inspired Idle-Skip bypasses MediaPipe when the
        preprocessed grayscale frame shows no significant change vs the
        previous processed frame.  A hard cap (max_skip_frames) ensures
        full processing is forced periodically even in a totally static scene.

        V5.2 change: the BGR→Gray conversion is now computed once and shared
        between the brightness measurement and the Idle-Skip diff (FIX-7).
        A shape-guard prevents cv2.absdiff() from receiving mismatched arrays
        when the frame size changes between calls (FIX-8).

        Note [FIX-10]: this method is unaware of any frame_skip logic applied
        by the caller before process_frame() is invoked.  The effective skip
        rate is the product of both layers; keep frame_skip=1 to rely solely
        on Idle-Skip.
        """
        self.frame_count += 1
        now = time.time()

        # ── Pre-process ──────────────────────────────────────────────
        if already_preprocessed:
            processed = frame
            self.last_processed_shape = processed.shape[:2]
        else:
            processed = self._preprocess(frame)

        # [FIX-3] Flip only when configured (webcam mode).
        if self.config.flip_frame:
            processed = cv2.flip(processed, 1)

        h, w = processed.shape[:2]

        # [FIX-7] Single BGR→Gray conversion shared between brightness measurement
        # and the Idle-Skip diff.  Previously two separate cv2.cvtColor calls
        # (one for brightness, one for gray) were made per frame; now one
        # conversion serves both consumers, saving ~1 ms at 480×360.
        gray       = cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY)
        brightness = float(gray.mean())

        # ── [NEW-1] MPEG-inspired Idle-Skip ──────────────────────────

        if not self._has_significant_change(gray):
            # No meaningful change — skip MediaPipe and return cached result.
            self._skipped_frames += 1
            return self._last_metrics, None

        # Significant change detected — reset skip counter and update reference.
        self._skipped_frames = 0
        self._prev_gray      = gray

        # ── MediaPipe face mesh ───────────────────────────────────────
        rgb = cv2.cvtColor(processed, cv2.COLOR_BGR2RGB)
        rgb.flags.writeable = False

        try:
            face_results = self.face_mesh.process(rgb)
        except Exception:
            return None, None

        if not face_results or not face_results.multi_face_landmarks:
            self._yawn_open_start = None
            self._last_metrics    = None
            return None, face_results

        lm = face_results.multi_face_landmarks[0]
        ear_raw, mar_raw, roll_tilt, pitch = self._extract_features(lm, w, h)

        # ── EAR / MAR EMA ─────────────────────────────────────────────
        if self._ear_ema is None:
            self._ear_ema = ear_raw
        else:
            self._ear_ema = (
                self._ear_ema_alpha * ear_raw
                + (1.0 - self._ear_ema_alpha) * self._ear_ema
            )
        ear = self._ear_ema

        if self._mar_ema is None:
            self._mar_ema = mar_raw
        else:
            self._mar_ema = (
                self._mar_ema_alpha * mar_raw
                + (1.0 - self._mar_ema_alpha) * self._mar_ema
            )
        mar = self._mar_ema

        # ── History buffers ───────────────────────────────────────────
        mar_vel = abs(mar_raw - self._prev_mar) if self._prev_mar is not None else 0.0
        self.mar_vel_history.append(mar_vel)
        self._prev_mar = mar_raw

        self.raw_mar_history.append(mar_raw)
        self.mar_history.append(mar)
        self.tilt_history.append(roll_tilt)
        self.ear_window.append(ear)
        self._update_talking_context(mar_raw)

        # ── Calibration ───────────────────────────────────────────────
        if not self.calibrated:
            self._update_calibration(ear, mar, brightness, pitch)
        elif self.frame_count % self._UPDATE_INTERVAL_FRAMES == 0:
            self._online_update(ear, mar)

        # ── Eye-state ─────────────────────────────────────────────────
        ear_thresh = self.ear_thresh
        is_closed  = ear < ear_thresh
        blink      = is_closed and not self.last_blink_state
        self.last_blink_state   = is_closed
        self.consecutive_closed = (self.consecutive_closed + 1) if is_closed else 0

        ear_arr       = np.array(self.ear_window, dtype=np.float32)
        closure_ratio = float(np.count_nonzero(ear_arr < ear_thresh)) / max(len(ear_arr), 1)

        # ── Yawn gate ─────────────────────────────────────────────────
        if mar > self.mar_thresh:
            if self._yawn_open_start is None:
                self._yawn_open_start = now
        else:
            self._yawn_open_start = None

        mar_det_arr  = np.array(self.mar_history,     dtype=np.float32)
        raw_mar_arr  = np.array(self.raw_mar_history, dtype=np.float32)
        peak_mar_det = float(np.max(mar_det_arr)) if len(mar_det_arr) > 0 else 0.0
        yawn_conf    = self._yawn_confidence(mar_det_arr, raw_mar_arr, peak_mar_det, now)
        yawn_detected = yawn_conf >= 0.50

        # ── Drowsiness score ──────────────────────────────────────────
        prolonged_sig = min(1.0, self.consecutive_closed / max(self._PROLONGED_CLOSURE_FRAMES, 1))
        closure_sig   = min(1.0, closure_ratio / max(self._DROWSY_CLOSURE_RATIO, 1e-6))
        yawn_sig      = yawn_conf

        if self.calibrated and self.baseline_ear is not None:
            alert_ear    = self.baseline_ear * self._EAR_DROP_ALERT_RATIO
            ear_drop_sig = float(np.clip(1.0 - ear / max(alert_ear, 1e-6), 0.0, 1.0))
        else:
            ear_drop_sig = 0.0

        tilt_sig     = min(1.0, roll_tilt / max(self._HEAD_TILT_HIGH, 1e-6))
        weighted_sum = (
            self._W_PROLONGED * prolonged_sig
            + self._W_CLOSURE  * closure_sig
            + self._W_YAWN     * yawn_sig
            + self._W_EAR_DROP * ear_drop_sig
            + self._W_TILT     * tilt_sig
        )
        raw_score = float(weighted_sum * 100)
        ds        = int(raw_score)

        # [FIX-1] Sustained-tilt penalty — now works because tilt_history maxlen=30.
        if len(self.tilt_history) >= self._TILT_HISTORY_LEN:
            avg_recent_tilt = float(np.mean(list(self.tilt_history)[-self._TILT_HISTORY_LEN:]))
            if avg_recent_tilt > 10.0:
                sustained_penalty = min(15, int((avg_recent_tilt - 10.0) * 1.5))
                ds = min(100, ds + sustained_penalty)

        if self.consecutive_closed >= self._PROLONGED_CLOSURE_FRAMES:
            if self._is_reflex_closure(mar, now):
                # [FIX-6] Reflex pattern detected (sneeze / cough):
                # suppress the Emergency floor and cap score at 45.
                ds = min(ds, self._SNEEZE_SCORE_CAP)
            else:
                ds = max(ds, 85)
        elif (
            self.calibrated
            and self.baseline_ear is not None
            and ear < self.baseline_ear * self._EMERGENCY_EAR_RATIO
            and not self._is_reflex_closure(mar, now)   # [FIX-6] skip during reflex
        ):
            ds = max(ds, 70)

        ds = min(100, ds)

        confidence = self._compute_confidence(ear, roll_tilt, brightness, pitch)
        avg_tilt   = float(np.mean(self.tilt_history)) if self.tilt_history else 0.0

        # ── Build metrics ─────────────────────────────────────────────
        metrics = DetectionMetrics(
            timestamp      = datetime.now(),
            ear            = ear,
            raw_ear        = ear_raw,
            mouth_ratio    = mar,
            head_stability = avg_tilt,
            brightness     = brightness,
            drowsiness_score = ds,
            raw_score      = raw_score,
            # [FIX-5] stage field removed.
            risk_level     = self.get_risk_level(ds),
            confidence     = confidence,
            blink_count    = 1 if blink else 0,
            yawn_count     = 1 if (yawn_detected and not self.last_yawn_state) else 0,
            raw_head_tilt  = float(roll_tilt),
            raw_mouth_ratio = float(mar_raw),
        )

        self.last_yawn_state = yawn_detected
        self._last_metrics   = metrics      # cache for Idle-Skip
        return metrics, face_results

    # ------------------------------------------------------------------
    # Backward-compatible helpers
    # ------------------------------------------------------------------

    def calculate_ear(self, eye_landmarks: list, w: int, h: int) -> float:
        """Backward-compatible helper for external callers."""
        pts = np.array([(lm.x * w, lm.y * h) for lm in eye_landmarks], dtype=np.float32)
        v1  = np.linalg.norm(pts[1] - pts[5])
        v2  = np.linalg.norm(pts[2] - pts[4])
        hz  = np.linalg.norm(pts[0] - pts[3])
        return float((v1 + v2) / (2.0 * hz)) if hz > 1e-6 else 0.0

    def calculate_mouth_ratio(self, landmarks, w: int, h: int) -> float:
        """Backward-compatible helper for external callers."""
        top_pts = np.array(
            [[landmarks.landmark[i].x * w, landmarks.landmark[i].y * h]
             for i in self._MOUTH_TOP],
            dtype=np.float32,
        )
        bot_pts = np.array(
            [[landmarks.landmark[i].x * w, landmarks.landmark[i].y * h]
             for i in self._MOUTH_BOTTOM],
            dtype=np.float32,
        )
        vert  = np.linalg.norm(top_pts - bot_pts, axis=1)
        horiz = abs(
            (landmarks.landmark[self._MOUTH_RIGHT].x
             - landmarks.landmark[self._MOUTH_LEFT].x) * w
        )
        return float(np.mean(vert) / horiz) if horiz > 1e-6 else 0.0

    def get_brightness(self, frame: np.ndarray) -> float:
        """Backward-compatible helper for external callers."""
        return float(cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY).mean())

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def cleanup(self) -> None:
        """Release MediaPipe resources."""
        if self.face_mesh:
            self.face_mesh.close()

    def close(self) -> None:
        """Release MediaPipe resources."""
        self.cleanup()

    def __enter__(self) -> "DetectionEngine":
        return self

    def __exit__(self, *_: object) -> None:
        self.cleanup()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def is_calibrated(self) -> bool:
        return self.calibrated

    @property
    def active_ear_threshold(self) -> float:
        return self.ear_thresh

    @property
    def active_mar_threshold(self) -> float:
        return self.mar_thresh


# ---------------------------------------------------------------------------
# Aliases for backward compatibility
# ---------------------------------------------------------------------------

AdaptiveDrowsinessDetector = DetectionEngine
HELIXDetectionEngineV5     = DetectionEngine
HELIXDetectionEngineV5_2   = DetectionEngine
# Older aliases kept so existing imports do not break.
HELIXDetectionEngineV4     = DetectionEngine


# ---------------------------------------------------------------------------
# Standalone utilities
# ---------------------------------------------------------------------------

def extract_calibration_samples(
    video_path: str,
    config: Optional[DetectorConfig] = None,
    max_frames: int = 450,
) -> Optional[Tuple[List[float], List[float], List[float]]]:
    """Extract EAR, MAR, and pitch samples for external calibration."""
    config = config or DetectorConfig(flip_frame=False)
    cap    = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return None

    ears:    List[float] = []
    mars:    List[float] = []
    pitches: List[float] = []

    with DetectionEngine(config) as engine:
        frame_idx = 0
        try:
            while cap.isOpened() and frame_idx < max_frames:
                ret, frame = cap.read()
                if not ret:
                    break
                frame_idx += 1

                processed  = engine._preprocess(frame)
                h, w       = processed.shape[:2]
                # [FIX-7] Reuse the gray frame for brightness instead of a
                # separate cvtColor call.
                gray_calib = cv2.cvtColor(processed, cv2.COLOR_BGR2GRAY)
                brightness = float(gray_calib.mean())
                if not (config.min_brightness <= brightness <= config.max_brightness):
                    continue

                rgb = cv2.cvtColor(processed, cv2.COLOR_BGR2RGB)
                rgb.flags.writeable = False
                mp_results = engine.face_mesh.process(rgb)
                if not mp_results or not mp_results.multi_face_landmarks:
                    continue

                lm  = mp_results.multi_face_landmarks[0]
                ear, mar, _, pitch = engine._extract_features(lm, w, h)
                ears.append(ear)
                mars.append(mar)
                pitches.append(pitch)
        finally:
            cap.release()

    if len(ears) < 30:
        return None

    return ears, mars, pitches


def analyze_video(
    video_path:    str,
    config:        Optional[DetectorConfig] = None,
    calib_ears:    Optional[List[float]] = None,
    calib_mars:    Optional[List[float]] = None,
    calib_pitches: Optional[List[float]] = None,
) -> Optional[Dict[str, Any]]:
    """Run offline video analysis with the V5 standalone engine."""
    # [FIX-3] Disable flip for offline video files.
    config = config or DetectorConfig(flip_frame=False)

    results: Dict[str, Any] = {
        "latencies":          [],
        "baseline_ear":       None,
        "eye_stats":          {"avg_ear": 0.0, "closure_ratio": 0.0, "prolonged": False},
        "yawn_detected":      False,
        "eye_drowsy_detected": False,
        "ear_thresh":         0.0,
        "calibrated":         False,
        "peak_mar":           0.0,
        "max_tilt":           0.0,
        "mar_energy":         0.0,
        "mar_thresh":         0.0,
        "calib_summary":      "N/A",
        "calib_mode":         "in-video",
        "skipped_frames":     0,
    }

    cap = cv2.VideoCapture(str(video_path))
    if not cap.isOpened():
        return None

    src_fps = cap.get(cv2.CAP_PROP_FPS)
    src_fps = float(src_fps) if 5.0 <= src_fps <= 240.0 else 30.0

    ears:                  List[float] = []
    closures:              List[float] = []
    peak_mar               = 0.0
    max_tilt               = 0.0
    max_consecutive_closed = 0

    with DetectionEngine(config) as detector:
        detector.video_fps = src_fps

        if calib_ears is not None and calib_mars is not None:
            success = detector.inject_calibration(calib_ears, calib_mars, calib_pitches)
            results["calib_mode"] = "external-SLCP" if success else "fixed-fallback"

        while cap.isOpened():
            ret, frame = cap.read()
            if not ret:
                break

            t0      = time.perf_counter()
            metrics = detector.process_frame(frame)
            lat_ms  = (time.perf_counter() - t0) * 1000.0
            results["latencies"].append(lat_ms)

            if not metrics:
                continue

            ears.append(metrics.ear)
            closures.append(1.0 if metrics.ear < detector.ear_thresh else 0.0)
            peak_mar               = max(peak_mar,               metrics.mouth_ratio)
            max_tilt               = max(max_tilt,               metrics.head_stability)
            max_consecutive_closed = max(max_consecutive_closed, detector.consecutive_closed)

            if metrics.yawn_count > 0:
                results["yawn_detected"] = True

            if detector.consecutive_closed >= detector._PROLONGED_CLOSURE_FRAMES:
                results["eye_stats"]["prolonged"] = True

        results["skipped_frames"] = detector._skipped_frames

    results["eye_drowsy_detected"] = (
        max_consecutive_closed >= DetectionEngine._PROLONGED_CLOSURE_FRAMES
    )

    cap.release()

    if ears:
        mar_arr    = np.array(list(detector.mar_history), dtype=np.float32)
        mar_energy = float(np.sum(np.abs(np.diff(mar_arr)))) if len(mar_arr) > 1 else 0.0

        results["eye_stats"]["avg_ear"]      = float(np.mean(ears))
        results["eye_stats"]["closure_ratio"] = float(np.mean(closures))
        results["baseline_ear"] = detector.baseline_ear
        results["ear_thresh"]   = detector.ear_thresh
        results["mar_thresh"]   = detector.mar_thresh
        results["calibrated"]   = detector.calibrated
        results["peak_mar"]     = peak_mar
        results["max_tilt"]     = max_tilt
        results["mar_energy"]   = mar_energy
        results["calib_summary"] = (
            f"B={detector.baseline_ear:.3f}|IQR={detector._ear_iqr:.4f}"
            if detector.calibrated and detector._ear_iqr
            else "Failed"
        )

    return results


def compute_metrics(tp: int, tn: int, fp: int, fn: int) -> Dict[str, float]:
    """Compute standard binary classification metrics."""
    total = tp + tn + fp + fn
    acc   = (tp + tn) / total if total > 0 else 0.0
    prec  = tp / (tp + fp)   if (tp + fp) > 0 else 0.0
    rec   = tp / (tp + fn)   if (tp + fn) > 0 else 0.0
    spec  = tn / (tn + fp)   if (tn + fp) > 0 else 0.0
    f1    = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr   = fp / (fp + tn)   if (fp + tn) > 0 else 0.0
    npv   = tn / (tn + fn)   if (tn + fn) > 0 else 0.0
    denom = np.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc   = (tp * tn - fp * fn) / denom if denom > 0 else 0.0
    return {
        "accuracy":    acc,
        "precision":   prec,
        "recall":      rec,
        "specificity": spec,
        "f1":          f1,
        "fpr":         fpr,
        "npv":         npv,
        "mcc":         mcc,
    }


# ---------------------------------------------------------------------------
# Default config objects
# ---------------------------------------------------------------------------

YAWDD_CONFIG  = DetectorConfig(flip_frame=False)
WEBCAM_CONFIG = DetectorConfig(flip_frame=True)


# ---------------------------------------------------------------------------
# __main__ — live webcam demo
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 60)
    print("  HELIX Detection Engine V5.2")
    print("  Standalone engine aligned with HELIX V10.1")
    print("=" * 60)

    # [FIX-10] Use frame_skip=1 (default) so the only active frame-dropping
    # mechanism is Idle-Skip.  Setting frame_skip > 1 here would stack two
    # independent skip layers and widen the staleness window; see the
    # DetectorConfig.max_skip_frames comment for the formula.
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        raise SystemExit("[ERROR] Cannot open webcam.")

    cap.set(cv2.CAP_PROP_FRAME_WIDTH,  640)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
    cap.set(cv2.CAP_PROP_FPS,          30)

    fps_counter = deque(maxlen=30)
    frame_idx   = 0

    risk_colors = {
        "low":       (0, 200,   0),
        "moderate":  (0, 200, 255),
        "high":      (0, 140, 255),
        "critical":  (0,  60, 255),
        "emergency": (0,   0, 255),
    }

    print("[INFO] Calibrating for 5 seconds — look at the camera normally.")
    print("[INFO] Press Q to quit.")

    with DetectionEngine(WEBCAM_CONFIG) as detector:
        while True:
            ret, frame = cap.read()
            if not ret:
                break

            frame_idx += 1
            t0 = time.perf_counter()

            if frame_idx % WEBCAM_CONFIG.frame_skip != 0:
                cv2.imshow("HELIX Detection Engine V5.1", frame)
                if cv2.waitKey(1) & 0xFF == ord("q"):
                    break
                continue

            metrics = detector.process_frame(frame)
            fps_counter.append(1.0 / max(time.perf_counter() - t0, 1e-6))
            avg_fps = float(np.mean(fps_counter))

            display = frame.copy()
            _, w_disp = display.shape[:2]

            if metrics:
                color = risk_colors.get(metrics.risk_level, (255, 255, 255))
                cv2.rectangle(display, (0, 0), (w_disp, 100), (20, 20, 20), -1)

                cv2.putText(
                    display,
                    f"DS: {metrics.drowsiness_score}% [{metrics.risk_level.upper()}]"
                    f"  Conf: {metrics.confidence:.2f}",
                    (10, 28),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.72, color, 2,
                )
                cv2.putText(
                    display,
                    f"EAR: {metrics.ear:.3f}  MAR: {metrics.mouth_ratio:.3f}"
                    f"  Tilt: {metrics.head_stability:.2f}",
                    (10, 56),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.55, (200, 200, 200), 1,
                )
                skip_info  = f"Skip: {detector._skipped_frames}"
                calib_text = (
                    f"tau_EAR={detector.ear_thresh:.3f}  tau_MAR={detector.mar_thresh:.3f}"
                    if detector.calibrated
                    else "Calibrating..."
                )
                cv2.putText(
                    display,
                    f"FPS: {avg_fps:.1f} | {calib_text} | {skip_info}",
                    (10, 82),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.50, (150, 150, 150), 1,
                )

                bar_w = int((metrics.drowsiness_score / 100.0) * (w_disp - 20))
                cv2.rectangle(display, (10, 108), (w_disp - 10, 120), (50,  50,  50), -1)
                cv2.rectangle(display, (10, 108), (10 + bar_w,  120), color,           -1)
            else:
                cv2.rectangle(display, (0, 0), (w_disp, 45), (20, 20, 20), -1)
                cv2.putText(
                    display,
                    "No face detected",
                    (10, 28),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.75, (100, 100, 255), 2,
                )

            cv2.imshow("HELIX Detection Engine V5.1", display)
            if cv2.waitKey(1) & 0xFF == ord("q"):
                break

    cap.release()
    cv2.destroyAllWindows()
