# Detection engines (V5.2 and V4)

Standalone detection engines retained in this release. They implement the landmark/EAR/MAR/head-pose
pipeline without the V11/V10 process pipeline, database, reporting, and UI layers.

- `HELIX_Detection_Engine_V5_2.py` — V5.2 (includes MPEG-inspired idle-skip and reflex-closure
  suppression).
- `HELIX_Detection_Engine_V4.py` — V4 (earlier baseline).

Both files can be imported as modules or run from the command line for offline video analysis.
