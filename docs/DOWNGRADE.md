# Downgrading from V12 to V11 and below

HELIX V12 keeps a representative build from each older line in [`../legacy/`](../legacy/):

| Target | File | Kind |
|---|---|---|
| V11.12 | `legacy/HELIX_V11_12_honest.py` | Full application |
| V10.6 | `legacy/HELIX_V10.6.py` | Full application |
| V5.2 | `legacy/HELIX_Detection_Engine_V5_2.py` | Detection engine |
| V4 | `legacy/HELIX_Detection_Engine_V4.py` | Detection engine |

V12.1 remains the recommended version. Downgrade only when you need older behaviour, are
reproducing an earlier experiment, or are isolating a V12 regression.

## Before you downgrade

1. **Stop HELIX completely.** Do not run two versions against the same camera or runtime folder.
2. **Back up the V12 runtime directory.** At minimum: `config.json`, `drowsiness_data.db`,
   `helix_blackbox.db`, `helix_profiles.db`, `helix_forensic_audit.log`, and
   `helix_session.key`.
3. **Use a separate working directory for the old version.** Database schemas are not guaranteed
   to be compatible in either direction, and report filenames overlap. A separate directory is the
   safest way to avoid mixing sessions.
4. **Expect configuration differences.** V11/V10 support most of the same keys but may ignore or
   require different ones. Start from the defaults and copy only the keys you need.

## Recommended downgrade procedure

### 1. Create an isolated runtime directory

```bash
mkdir -p runtime-v11
cp config.json runtime-v11/ 2>/dev/null || true
```

### 2. Make the face model available

The release model is at `models/face_landmarker.task`.

- V11.12 searches `models/` automatically when launched from the release root.
- V10.6 searches `models/` as well, then tries to download the model if it is missing.
- You can always set an explicit directory:

```bash
export HELIX_MODEL_DIR="$PWD/models"
```

### 3. Configure integrations (optional)

Telegram and MQTT are opt-in in the archived builds:

```bash
export TELEGRAM_BOT_TOKEN="..."
export TELEGRAM_CHAT_ID="..."
```

Leave both unset to keep Telegram disabled.

### 4. Run from the isolated directory

```bash
cd runtime-v11
python ../legacy/HELIX_V11_12_honest.py
```

or:

```bash
cd runtime-v11
python ../legacy/HELIX_V10.6.py
```

Keep the terminal in `runtime-v11/` so all databases, logs, and reports are written there.

### 5. Return to V12

Stop the legacy build, then run V12 from the original runtime directory:

```bash
cd ..
python HELIX_V12_1.py
```

If you want to reuse the old session data, copy it back deliberately and verify that the V12
database opens correctly before relying on it. When in doubt, keep the datasets separate.

## Compatibility notes

- **V11.12:** last V11 line. The archive restores the missing `OutputProcess` class declaration
  that prevented the original file from starting. Behaviour is otherwise unchanged.
- **V10.6:** last V10 line; the archive removes embedded credentials, adds the local model search
  path, and guards the Windows-only `winsound` import so the file can start on Linux/macOS.
- **V5.2 / V4:** detection engines, not full applications. They expose the landmark/EAR/MAR/head
  pose pipeline for offline analysis and do not provide the V12 process pipeline, database,
  reporting, or UI layers.
- **Metrics:** V11 and V10 use earlier Kalman/score logic. Numbers are not directly comparable with
  V12.1, especially after calibration.
- **Artifacts:** logs and reports may share filenames with V12. The isolated directory prevents
  accidental overwrites.

## Why not include every historical build?

The workspace contains development snapshots, conflict copies, and intermediate variants. The
archive keeps the latest build of each line so the downgrade path is clear and reproducible.
If you need a specific intermediate build for an experiment, retrieve it from your own version
history rather than mixing it into the release.

## Support

Legacy builds are archived as-is. They are not covered by CI linting or the V12 support policy.
The static test suite only checks that they exist, compile, and contain no embedded credentials.
