"""Fuzzy Logic classifier for driver drowsiness.

Adds a Fuzzy-Logic classification path for HELIX.  It takes simple observed
features and returns an alarm stage in [0, 5].

Inputs
------
ear        Eye Aspect Ratio, roughly [0, 1]; lower = eyes more closed.
mar        Mouth Aspect Ratio, roughly [0, 1]; higher = mouth more open.
head_tilt  Head tilt in degrees; higher = more head-nod/tilt.
brightness Ambient brightness 0..255; low = dark scene (lower confidence).

Rule base (Mamdani-style, output membership levels LOW / MEDIUM / HIGH)
-----------------------------------------------------------------------
1. IF eyes_low(reliable) AND mouth_high   THEN drowsiness HIGH
2. IF eyes_low(reliable) AND tilt_high    THEN drowsiness HIGH
3. IF eyes_low(reliable)                  THEN drowsiness MEDIUM
4. IF mouth_high                          THEN drowsiness MEDIUM
5. IF tilt_high                           THEN drowsiness MEDIUM
6. IF eyes_ok AND mouth_ok AND tilt_ok    THEN drowsiness LOW

Aggregation uses max/min fuzzy AND/OR per rule.  Defuzzification uses a
centroid-like weighted average between output levels 0.0 (LOW), 0.5 (MEDIUM)
and 1.0 (HIGH); the resulting drowsiness_level in [0,1] is then mapped to
alarm stage 0..5.  Lighting affects confidence and whether EAR-only cues are
reliable; it is not treated as proof of drowsiness.

This is a transparent, testable classifier.  The shipped V11.12 application
imports it from ``engines/`` and fuses its drowsiness level into the weighted
score; a time-confirmed ``fuzzy_confirm_seconds`` window also feeds a
one-stage-at-a-time fast escalation path.  The weighted score + Kalman filter
+ hysteresis + staged frame counters remain the safety layer, so the Fuzzy
path can add evidence but cannot bypass recovery or alarm timing outright.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


# ── Fuzzy membership helpers ───────────────────────────────────────────────
def _clamp01(value: float) -> float:
    if value < 0.0:
        return 0.0
    if value > 1.0:
        return 1.0
    return float(value)


def low(x: float, a: float, b: float) -> float:
    """Trapezoid: 1 for x <= a, 0 for x >= b, linear in between."""
    if b == a:
        return 1.0 if x <= a else 0.0
    return _clamp01((b - x) / (b - a))


def high(x: float, a: float, b: float) -> float:
    """Trapezoid: 0 for x <= a, 1 for x >= b, linear in between."""
    if b == a:
        return 1.0 if x >= a else 0.0
    return _clamp01((x - a) / (b - a))


def triangle(x: float, a: float, b: float, c: float) -> float:
    """Triangular membership with peak 1 at b, 0 at a and c."""
    if x <= a or x >= c:
        return 0.0
    if x == b:
        return 1.0
    if x < b:
        return _clamp01((x - a) / (b - a))
    return _clamp01((c - x) / (c - b))


@dataclass
class FuzzyResult:
    stage: int                 # alarm stage 0..5
    level: float               # fuzzy drowsiness level in [0,1]
    confidence: float          # confidence in [0,1] (e.g. lighting quality)
    rules_fired: Dict[str, float]
    features: Dict[str, float]


class FuzzyDrowsinessClassifier:
    """Fuzzy Logic classifier producing an alarm stage in [0, 5]."""

    STAGE_BANDS = (0.10, 0.30, 0.50, 0.70, 0.90)  # level boundaries for stages 1..5

    def __init__(
        self,
        ear_low_a: float = 0.16,
        ear_low_b: float = 0.24,
        ear_ok_a: float = 0.18,
        ear_ok_b: float = 0.26,
        mar_high_a: float = 0.50,
        mar_high_b: float = 0.75,
        mar_ok_a: float = 0.40,
        mar_ok_b: float = 0.55,
        tilt_high_a: float = 12.0,
        tilt_high_b: float = 25.0,
        tilt_ok_a: float = 8.0,
        tilt_ok_b: float = 15.0,
        brightness_low_a: float = 30.0,
        brightness_low_b: float = 60.0,
        brightness_ok_a: float = 40.0,
        brightness_ok_b: float = 80.0,
    ) -> None:
        self.ear_low_a = ear_low_a
        self.ear_low_b = ear_low_b
        self.ear_ok_a = ear_ok_a
        self.ear_ok_b = ear_ok_b
        self.mar_high_a = mar_high_a
        self.mar_high_b = mar_high_b
        self.mar_ok_a = mar_ok_a
        self.mar_ok_b = mar_ok_b
        self.tilt_high_a = tilt_high_a
        self.tilt_high_b = tilt_high_b
        self.tilt_ok_a = tilt_ok_a
        self.tilt_ok_b = tilt_ok_b
        self.brightness_low_a = brightness_low_a
        self.brightness_low_b = brightness_low_b
        self.brightness_ok_a = brightness_ok_a
        self.brightness_ok_b = brightness_ok_b

    # ── Fuzzification ──────────────────────────────────────────────────────
    def _fuzzify(self, ear: float, mar: float, head_tilt: float, brightness: float) -> Dict[str, float]:
        ear = float(ear)
        mar = float(mar)
        head_tilt = float(head_tilt)
        brightness = float(brightness)

        ear_low = low(ear, self.ear_low_a, self.ear_low_b)
        ear_ok = high(ear, self.ear_ok_a, self.ear_ok_b)
        mouth_high = high(mar, self.mar_high_a, self.mar_high_b)
        mouth_ok = low(mar, self.mar_ok_a, self.mar_ok_b)
        tilt_high = high(head_tilt, self.tilt_high_a, self.tilt_high_b)
        tilt_ok = low(head_tilt, self.tilt_ok_a, self.tilt_ok_b)
        brightness_ok = high(brightness, self.brightness_ok_a, self.brightness_ok_b)
        brightness_low = low(brightness, self.brightness_low_a, self.brightness_low_b)

        return {
            "ear_low": ear_low,
            "ear_ok": ear_ok,
            "mouth_high": mouth_high,
            "mouth_ok": mouth_ok,
            "tilt_high": tilt_high,
            "tilt_ok": tilt_ok,
            "brightness_ok": brightness_ok,
            "brightness_low": brightness_low,
        }

    # ── Inference + defuzzification ────────────────────────────────────────
    def classify(self, ear: float, mar: float, head_tilt: float, brightness: float) -> FuzzyResult:
        m = self._fuzzify(ear, mar, head_tilt, brightness)

        ear_low_reliable = min(m["ear_low"], m["brightness_ok"])

        rules: Dict[str, float] = {
            "1_eyes_low_and_mouth_high": min(ear_low_reliable, m["mouth_high"]),
            "2_eyes_low_and_tilt_high": min(ear_low_reliable, m["tilt_high"]),
            "3_eyes_low": ear_low_reliable,
            "4_mouth_high": m["mouth_high"],
            "5_tilt_high": m["tilt_high"],
            "6_all_ok": min(m["ear_ok"], m["mouth_ok"], m["tilt_ok"]),
        }

        r_high = max(rules["1_eyes_low_and_mouth_high"], rules["2_eyes_low_and_tilt_high"])
        r_medium = max(rules["3_eyes_low"], rules["4_mouth_high"], rules["5_tilt_high"])
        r_low = rules["6_all_ok"]

        w_low = r_low
        w_medium = r_medium
        w_high = r_high
        total = w_low + w_medium + w_high
        if total > 1e-9:
            level = (0.0 * w_low + 0.5 * w_medium + 1.0 * w_high) / total
        else:
            level = 0.0
        level = _clamp01(level)

        stage = 0
        for i, boundary in enumerate(self.STAGE_BANDS, start=1):
            if level >= boundary:
                stage = i

        confidence = _clamp01(
            0.5 * m["brightness_ok"]
            + 0.5 * (1.0 - m["brightness_low"])
        )

        return FuzzyResult(
            stage=stage,
            level=level,
            confidence=confidence,
            rules_fired={k: round(v, 4) for k, v in rules.items()},
            features={
                "ear": float(ear),
                "mar": float(mar),
                "head_tilt": float(head_tilt),
                "brightness": float(brightness),
                **{k: round(v, 4) for k, v in m.items()},
            },
        )


def _demo(argv: list[str]) -> int:
    if len(argv) < 5:
        print("usage: python FuzzyDrowsinessClassifier.py EAR MAR HEAD_TILT BRIGHTNESS")
        print("example: python FuzzyDrowsinessClassifier.py 0.12 0.8 30 150")
        return 1
    ear, mar, head_tilt, brightness = (float(v) for v in argv[1:5])
    clf = FuzzyDrowsinessClassifier()
    result = clf.classify(ear=ear, mar=mar, head_tilt=head_tilt, brightness=brightness)
    print(f"stage={result.stage} level={result.level:.3f} confidence={result.confidence:.3f}")
    print("features:", result.features)
    print("rules_fired:", result.rules_fired)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(_demo(sys.argv))
