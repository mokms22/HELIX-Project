# Detection engines (V5.2 and V4)

Standalone detection engines retained in this release. They implement the landmark/EAR/MAR/head-pose
pipeline without the V11/V10 process pipeline, database, reporting, and UI layers.

- `HELIX_Detection_Engine_V5_2.py` — V5.2 (includes MPEG-inspired idle-skip and reflex-closure
  suppression).
- `HELIX_Detection_Engine_V4.py` — V4 (earlier baseline).
- `FuzzyDrowsinessClassifier.py` — Fuzzy Logic classifier (V11.12/V10.6 can share it; outputs
  alarm stage 0–5 from EAR + MAR + head tilt + lighting).

Both detection-engine files can be imported as modules or run from the command line for offline
video analysis. The Fuzzy classifier can be run as:

```bash
python engines/FuzzyDrowsinessClassifier.py EAR MAR HEAD_TILT BRIGHTNESS
```

It is tested in `tests/test_fuzzy.py`. It is offered as an alternative classification path and
must be evaluated against labelled data before replacing the current weighted scoring + Kalman +
hysteresis pipeline.
