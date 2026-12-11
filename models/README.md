# Face-landmark model

`face_landmarker.task` is the MediaPipe Face Landmarker model used by HELIX for
per-frame facial landmark detection.

- **Source:** Google MediaPipe
- **Download URL:**
  <https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task>
- **Model card / documentation:**
  <https://ai.google.dev/edge/mediapipe/solutions/vision/face_landmarker>
- **License:** the model is a third-party artifact and is **not** covered by the Apache 2.0 license of
  the HELIX source code. Refer to the MediaPipe model documentation and the license terms published
  by Google before redistributing it.

HELIX resolves the model in this order:

1. `$HELIX_MODEL_DIR/face_landmarker.task`
2. `<script directory>/face_landmarker.task`
3. `<script directory>/models/face_landmarker.task`
4. `<current working directory>/face_landmarker.task`
5. `<current working directory>/models/face_landmarker.task`

Keep the file name exactly `face_landmarker.task`.
