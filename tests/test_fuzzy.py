"""Runtime tests for the Fuzzy Drowsiness Classifier."""

from __future__ import annotations

import unittest

from engines.FuzzyDrowsinessClassifier import (
    FuzzyDrowsinessClassifier,
    low,
    high,
    triangle,
)


class TestMembership(unittest.TestCase):
    def test_low(self) -> None:
        self.assertAlmostEqual(low(0.1, 0.2, 0.4), 1.0)
        self.assertAlmostEqual(low(0.4, 0.2, 0.4), 0.0)
        self.assertAlmostEqual(low(0.3, 0.2, 0.4), 0.5)
        self.assertAlmostEqual(low(0.3, 0.2, 0.4), 0.5, places=3)

    def test_high(self) -> None:
        self.assertAlmostEqual(high(0.1, 0.2, 0.4), 0.0)
        self.assertAlmostEqual(high(0.4, 0.2, 0.4), 1.0)
        self.assertAlmostEqual(high(0.3, 0.2, 0.4), 0.5)

    def test_triangle(self) -> None:
        self.assertAlmostEqual(triangle(0.5, 0.0, 0.5, 1.0), 1.0)
        self.assertAlmostEqual(triangle(0.25, 0.0, 0.5, 1.0), 0.5)
        self.assertAlmostEqual(triangle(0.75, 0.0, 0.5, 1.0), 0.5)
        self.assertAlmostEqual(triangle(0.0, 0.0, 0.5, 1.0), 0.0)


class TestFuzzyDrowsinessClassifier(unittest.TestCase):
    def setUp(self) -> None:
        self.clf = FuzzyDrowsinessClassifier()

    def test_all_ok_returns_stage0(self) -> None:
        r = self.clf.classify(ear=0.30, mar=0.30, head_tilt=2.0, brightness=150.0)
        self.assertEqual(r.stage, 0)
        self.assertGreaterEqual(r.level, 0.0)
        self.assertLessEqual(r.level, 1.0)

    def test_stage_bounds(self) -> None:
        samples = [
            (0.12, 0.8, 30.0, 150.0),
            (0.12, 0.8, 30.0, 10.0),
            (0.12, 0.1, 30.0, 150.0),
            (0.30, 0.8, 2.0, 150.0),
            (0.30, 0.1, 30.0, 150.0),
            (0.12, 0.8, 30.0, 150.0),
        ]
        for ear, mar, tilt, bright in samples:
            r = self.clf.classify(ear=ear, mar=mar, head_tilt=tilt, brightness=bright)
            self.assertGreaterEqual(r.stage, 0)
            self.assertLessEqual(r.stage, 5)

    def test_eyes_low_triggers_positive_when_bright(self) -> None:
        r = self.clf.classify(ear=0.12, mar=0.30, head_tilt=2.0, brightness=150.0)
        self.assertGreater(r.stage, 0)
        self.assertGreater(r.level, 0.0)

    def test_mouth_high_triggers_positive(self) -> None:
        r = self.clf.classify(ear=0.30, mar=0.80, head_tilt=2.0, brightness=150.0)
        self.assertGreater(r.stage, 0)

    def test_tilt_high_triggers_positive(self) -> None:
        r = self.clf.classify(ear=0.30, mar=0.30, head_tilt=30.0, brightness=150.0)
        self.assertGreater(r.stage, 0)

    def test_combination_returns_higher_stage(self) -> None:
        single = self.clf.classify(ear=0.12, mar=0.30, head_tilt=2.0, brightness=150.0)
        combo = self.clf.classify(ear=0.12, mar=0.80, head_tilt=30.0, brightness=150.0)
        self.assertGreaterEqual(combo.stage, single.stage)
        self.assertGreaterEqual(combo.level, single.level)

    def test_dark_scene_does_not_trigger_on_ear_alone(self) -> None:
        bright = self.clf.classify(ear=0.12, mar=0.30, head_tilt=2.0, brightness=150.0)
        dark = self.clf.classify(ear=0.12, mar=0.30, head_tilt=2.0, brightness=10.0)
        self.assertGreaterEqual(bright.level, dark.level)

    def test_more_drowsy_features_not_less(self) -> None:
        low_r = self.clf.classify(ear=0.30, mar=0.30, head_tilt=2.0, brightness=150.0)
        high_r = self.clf.classify(ear=0.12, mar=0.80, head_tilt=30.0, brightness=150.0)
        self.assertGreaterEqual(high_r.stage, low_r.stage)

    def test_result_fields(self) -> None:
        r = self.clf.classify(ear=0.12, mar=0.8, head_tilt=30.0, brightness=150.0)
        self.assertIn("ear_low", r.features)
        self.assertIn("mouth_high", r.features)
        self.assertIn("tilt_high", r.features)
        self.assertIn("1_eyes_low_and_mouth_high", r.rules_fired)
        self.assertIn("6_all_ok", r.rules_fired)


if __name__ == "__main__":
    unittest.main()
