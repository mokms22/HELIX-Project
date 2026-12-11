# Standalone engines and filters

Reusable modules retained in this release. They can be imported by the V11/V10 applications or used
offline without the full process pipeline, database, reporting, and UI layers.

- `HELIX_Detection_Engine_V5_2.py` — V5.2 (includes MPEG-inspired idle-skip and reflex-closure
  suppression).
- `HELIX_Detection_Engine_V4.py` — V4 (earlier baseline).
- `FuzzyDrowsinessClassifier.py` — Mamdani Fuzzy Logic classifier (outputs alarm stage 0–5 from
  EAR + MAR + head tilt + lighting). V11.12 fuses its level into the weighted score and uses a
  time-confirmed fast escalation path.
- `StateSpaceKalman.py` — 2-state linear state-space Kalman filter with `A/B/C/D`, `Q/R`, MIMO
  measurements, optional control input, and Joseph-form covariance update. V11.12 and V10.6 use
  a 2-state constant-velocity `[score, velocity]` model with live `dt`; `kalman_filter_type =
  "scalar"` selects the legacy 1-D smoother.

The detection engines can be imported as modules or run from the command line for offline video
analysis. The Fuzzy classifier can be run as:

```bash
python engines/FuzzyDrowsinessClassifier.py EAR MAR HEAD_TILT BRIGHTNESS
```

Fuzzy and state-space tests live in `tests/test_fuzzy.py` and `tests/test_state_space_kalman.py`.
The Fuzzy path is active in V11.12 but remains a supporting signal: weighted scoring, Kalman
smoothing, hysteresis, frame counters, and recovery logic are still the safety layer.
