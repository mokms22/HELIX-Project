"""Tests for the V11.12 UX changes: monitor-only security, face mesh, config.

The application import needs the runtime stack (OpenCV, MediaPipe, ...).  The
rest of the suite is dependency-free, so these tests skip cleanly on a bare
Python image and run in CI where requirements.txt is installed.
"""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from types import SimpleNamespace


_RUNTIME_AVAILABLE = False
_LOAD_ERROR = None

try:
    import cv2
    import numpy as np

    _ = cv2.__version__  # import check (keeps pyflakes happy)

    _APP_PATH = Path(__file__).resolve().parents[1] / "HELIX_V11.12.py"
    _spec = importlib.util.spec_from_file_location("helix_v11_12_ux", _APP_PATH)
    _helix = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_helix)
    _RUNTIME_AVAILABLE = True
except Exception as exc:  # pragma: no cover - bare-Python CI path
    _LOAD_ERROR = exc
    _helix = None
    np = None


def _fake_face_landmarks(count: int = 468):
    landmarks = [
        SimpleNamespace(x=(i % 20) / 20.0, y=(i % 15) / 15.0)
        for i in range(count)
    ]
    return SimpleNamespace(multi_face_landmarks=[SimpleNamespace(landmark=landmarks)])


@unittest.skipUnless(_RUNTIME_AVAILABLE, f"runtime deps unavailable: {_LOAD_ERROR}")
class TestSecurityStatus(unittest.TestCase):
    def test_monitor_only_by_default(self) -> None:
        blocked, status = _helix._build_security_status(False, True, False)
        self.assertFalse(blocked)
        self.assertEqual(status, "monitor-only:liveness")

    def test_monitor_only_sensor(self) -> None:
        blocked, status = _helix._build_security_status(False, False, True)
        self.assertFalse(blocked)
        self.assertEqual(status, "monitor-only:sensor")

    def test_blocking_enabled_liveness(self) -> None:
        blocked, status = _helix._build_security_status(True, True, False)
        self.assertTrue(blocked)
        self.assertEqual(status, "blocked:liveness")

    def test_blocking_enabled_both(self) -> None:
        blocked, status = _helix._build_security_status(True, False, False)
        self.assertTrue(blocked)
        self.assertEqual(status, "blocked:sensor+liveness")

    def test_trusted(self) -> None:
        blocked, status = _helix._build_security_status(True, True, True)
        self.assertFalse(blocked)
        self.assertEqual(status, "trusted")

    def test_config_defaults_are_monitor_only(self) -> None:
        cfg = _helix.SystemConfig()
        self.assertFalse(cfg.security_blocking_enabled)
        self.assertTrue(cfg.face_mesh_enabled)
        self.assertTrue(cfg.voice_only_alerts)
        self.assertEqual(cfg.camera_fourcc, "MJPG")
        self.assertTrue(cfg.fuzzy_logic_enabled)
        self.assertGreater(cfg.fuzzy_confirm_seconds, 0.0)
        self.assertGreater(cfg.fuzzy_hold_seconds, 0.0)
        self.assertEqual(cfg.kalman_filter_type, "state_space")
        self.assertGreater(cfg.kalman_velocity_noise, 0.0)


@unittest.skipUnless(_RUNTIME_AVAILABLE, f"runtime deps unavailable: {_LOAD_ERROR}")
class TestFaceMesh(unittest.TestCase):
    def test_draws_mesh(self) -> None:
        frame = np.zeros((240, 320, 3), dtype=np.uint8)
        out = _helix._draw_face_mesh(frame, _fake_face_landmarks(), "high")
        self.assertEqual(out.shape, frame.shape)
        self.assertGreater(int(out.sum()), 0)  # pixels were drawn
        self.assertEqual(int(frame.sum()), 0)  # source untouched

    def test_returns_frame_without_landmarks(self) -> None:
        frame = np.zeros((120, 160, 3), dtype=np.uint8)
        self.assertIs(_helix._draw_face_mesh(frame, None), frame)
        empty = SimpleNamespace(multi_face_landmarks=[])
        self.assertIs(_helix._draw_face_mesh(frame, empty), frame)

    def test_returns_frame_when_frame_missing(self) -> None:
        self.assertIsNone(_helix._draw_face_mesh(None, _fake_face_landmarks()))


@unittest.skipUnless(_RUNTIME_AVAILABLE, f"runtime deps unavailable: {_LOAD_ERROR}")
class TestFuzzyFusion(unittest.TestCase):
    def test_fuzzy_score_can_only_raise_weighted_score(self) -> None:
        result = SimpleNamespace(level=0.6, confidence=1.0)
        self.assertAlmostEqual(
            _helix._fuzzy_fusion_score(10.0, result), 60.0, places=3
        )
        self.assertAlmostEqual(
            _helix._fuzzy_fusion_score(80.0, result), 80.0, places=3
        )

    def test_fuzzy_score_none_is_passthrough(self) -> None:
        self.assertEqual(_helix._fuzzy_fusion_score(42.0, None), 42.0)

    def test_low_light_reduces_fuzzy_contribution(self) -> None:
        bright = SimpleNamespace(level=0.6, confidence=1.0)
        dark = SimpleNamespace(level=0.6, confidence=0.0)
        self.assertLess(
            _helix._fuzzy_fusion_score(0.0, dark),
            _helix._fuzzy_fusion_score(0.0, bright),
        )

    def test_fast_path_escalates_one_stage_at_a_time(self) -> None:
        self.assertEqual(_helix._fuzzy_escalation_stage(3, 0), 1)
        self.assertEqual(_helix._fuzzy_escalation_stage(3, 1), 2)
        self.assertEqual(_helix._fuzzy_escalation_stage(3, 2), 3)
        self.assertEqual(_helix._fuzzy_escalation_stage(5, 0), 1)

    def test_fast_path_ignores_low_stages(self) -> None:
        self.assertEqual(_helix._fuzzy_escalation_stage(0, 0), 0)
        self.assertEqual(_helix._fuzzy_escalation_stage(1, 0), 0)

    def test_fast_path_never_exceeds_classifier_stage(self) -> None:
        self.assertEqual(_helix._fuzzy_escalation_stage(2, 4), 2)

    def test_fast_path_caps_at_urgent_stage(self) -> None:
        self.assertEqual(_helix._fuzzy_escalation_stage(5, 2), 3)
        self.assertEqual(_helix._fuzzy_escalation_stage(4, 3), 3)


@unittest.skipUnless(_RUNTIME_AVAILABLE, f"runtime deps unavailable: {_LOAD_ERROR}")
class TestStateSpaceWiring(unittest.TestCase):
    def test_control_process_builds_score_filter(self) -> None:
        self.assertIn("_build_score_filter", _helix.ControlProcess.__dict__)
        self.assertIn("_kalman_dt", _helix.ControlProcess.__dict__)

    def test_state_space_builder_available(self) -> None:
        self.assertTrue(_helix.STATE_SPACE_AVAILABLE)
        score_filter = _helix.build_drowsiness_filter(initial_estimate=10.0)
        self.assertEqual(score_filter.state[0], 10.0)
        self.assertEqual(score_filter.state[1], 0.0)


if __name__ == "__main__":
    unittest.main()
