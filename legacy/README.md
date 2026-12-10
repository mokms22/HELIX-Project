# Legacy releases (V11 and below)

This folder keeps one representative release from each older HELIX line so that users can
downgrade, reproduce earlier experiments, or compare detection behaviour against V12.

> **Unsupported archive.** These files are provided for research and downgrade purposes only.
> They are not maintained, not covered by the V12 support policy, and may not match the current
> configuration/database schemas. See [`../docs/DOWNGRADE.md`](../docs/DOWNGRADE.md).

## Contents

| File | Line | Type | Notes |
|---|---|---|---|
| `HELIX_V11_12_honest.py` | V11.12 | Full application | Last V11 build ("honest" metric variant). |
| `HELIX_V10.6.py` | V10.6 | Full application | Last V10 build. |
| `HELIX_Detection_Engine_V5_2.py` | V5.2 | Detection engine | Standalone engine for offline video/CEW analysis. |
| `HELIX_Detection_Engine_V4.py` | V4 | Detection engine | Earlier standalone engine. |

## Changes applied to the archived files

The archive is intentionally close to the original sources. Only the following changes were made:

1. **Telegram credentials removed.** Every V10/V11 source contained an embedded bot token and a
   personal chat ID. They are replaced by `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` lookups, and
   Telegram is disabled by default.
2. **Missing `OutputProcess` class restored in V11.12.** The original V11.11/V11.12 files had the
   same packaging defect as the original V12 files: the `OutputProcess` methods were attached to
   `ControlProcess`, so the application failed at startup with `NameError`. The class header was
   restored. No other behaviour was changed.
3. **`models/` added to the model search path.** V11.12 and V10.6 now look for
   `face_landmarker.task` in `models/` next to the script and in the working directory before
   falling back to a download.
4. **`winsound` import guarded in V10.6.** The original file imported the Windows-only module
   unconditionally; the archive falls back to console beeps on Linux/macOS.

No detection, filtering, alarm, or reporting logic was modified.

## Running a legacy build

From the release root:

```bash
python legacy/HELIX_V11_12_honest.py
python legacy/HELIX_V10.6.py
```

The V5.2/V4 engines are standalone modules; they can be imported by analysis scripts or run from
the command line for offline video work.

Use a **separate working directory** for legacy runs so their databases, logs, and reports do not
mix with V12 artifacts. See [`../docs/DOWNGRADE.md`](../docs/DOWNGRADE.md) for the full procedure.

## Security

The original development copies of these files still exist outside this release and still contain
the old Telegram token. Revoke that token with BotFather before sharing or running any older build.
Never commit `.env`, `config.json`, bot tokens, or generated databases.
