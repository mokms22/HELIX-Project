# Data handling and privacy

## Short answer

HELIX is a local research prototype, not a data-free application. It reads webcam frames to compute
facial metrics, writes derived session data and audit records to the runtime directory, and can
create images or reports. **No external transmission is enabled by default.** Telegram, MQTT, GPS,
or other external services can transmit data only when a deployment enables and configures them.

The phrase "local-only" in this document means that generated data remains on the host; it does not
mean that HELIX collects no data.

## Data processed

| Category | Examples |
|---|---|
| Camera data | Raw frames in memory for landmark detection/display; optional JPEG snapshots for emergency alerts or generated reports. Continuous raw-video recording is not implied. |
| Facial measurements | MediaPipe face landmarks, EAR, MAR, raw vs filtered mouth/EAR values, head tilt, head stability, brightness, blink count, yawn count. |
| Drowsiness state | Raw drowsiness score, smoothed score, risk level, stage, confidence, Fuzzy stage/level/confidence, Kalman velocity, frame/drowsy counters. |
| Session data | Session identifier, timestamps, alerts, session metrics, runtime FPS, CPU/RAM or hardware profile, generated report data. |
| Personalisation | Per-driver calibration, baseline thresholds, SLCP/OPTC adaptive values, behavioural profile, anomaly score, long-session preferences. |
| Security audit | Sensor/liveness findings, packet verification events, alarm stage, risk level, EAR/MAR/score, security status, audit-chain events. |
| Location (conditional) | If GPS support is explicitly enabled, latitude, longitude, address, city, country, maps URL, timestamp. |
| Remote messages (conditional) | Telegram alerts/reports, optional driver photos, GPS location, session summaries; MQTT session/metric/alert/SOS payloads, optional image payload, location payload. |

## Local storage

Depending on which features run, generated runtime files can include:

- `drowsiness_data.db`
- `drowsiness_data.db-wal`, `drowsiness_data.db-shm`
- `helix_blackbox.db`
- `helix_profiles.db`
- `driver_aware_system_log.txt`
- `driver_metrics_all.txt`
- `helix_forensic_audit.log`
- `helix_db_integrity.json`
- `iso21434_compliance.jsonl`
- `ieee_*.png`
- `stage5_snapshot_*.jpg`, `driver_photo_*.jpg`, `pdf_stage5_snapshot_*.jpg`, other generated snapshots
- `telegram_local_storage/` (or `local_telegram_storage_dir` if configured)
- `helix_session.key`
- generated PDFs, plots, reports, and temporary artifacts

Some files are encrypted or tamper-evident, but **local `.gitignore` rules do not encrypt runtime
data or provide data retention limits**. Treat the whole runtime directory as personal data.

## External transmission

No cloud dependency is required. Local voice alerts are not a cloud telephony integration.

### Disabled by default

- `telegram_enabled = false`
- `mqtt_enabled = false`
- GPS is disabled in the shipped releases (`GPS_AVAILABLE = false` in V11.12 and V10.6).
- `send_driver_photos` and generated-report switches control optional artifacts/messages, not
  external transmission by themselves; they only take effect when a compatible output path is
  enabled.

### Enabled only by explicit configuration

- **Telegram:** alerts, session reports, generated plots, optional driver snapshots, GPS location in
  emergency scenarios when `send_driver_photos` and Telegram are enabled. Requires
  `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` (or supported legacy configuration where documented).
- **MQTT:** realtime metrics, alerts, session start/end, security events, optional SOS payloads,
  optional driver snapshot, optional location. Requires MQTT configuration; TLS/mTLS material can be
  supplied through environment variables. `MQTT_HOST` also enables MQTT in the shipped app wiring.
- **GPS / location:** currently not active. The implemented `update_gps_location()` uses
  `geocoder.ip('me')`, i.e. IP-derived location, rather than a physical GPS receiver, but it only
  runs when `GPS_AVAILABLE` is enabled. Location can be included in emergency notifications and
  logs when GPS data is present.

### Generated artifact retention

`_remove_local_file()` has two modes controlled by `keep_telegram_files_local`:

- `keep_telegram_files_local = true` (default): move generated artifacts to `telegram_local_storage/`
  (or `local_telegram_storage_dir`).
- `keep_telegram_files_local = false`: remove generated artifacts.

**Release note:** the shipped V11.12 and V10.6 startup currently set `keep_telegram_files_local` to
`true`. With those apps, generated artifacts are moved to local storage rather than deleted;
setting `keep_telegram_files_local=false` in `config.json` has no effect unless that startup
override is removed. This retention switch does not erase unrelated logs, databases, reports, or
backups.

## Local-only operation

To keep all output local:

```json
{
  "telegram_enabled": false,
  "send_driver_photos": false,
  "send_performance_plots": false,
  "send_alarm_dynamics_plot": false,
  "send_iot_latency_plot": false,
  "send_optc_plot": false
}
```

Do not set `TELEGRAM_*`, `MQTT_*`, or location-related credentials. Leave `MQTT_HOST` unset; in the
shipped apps, `MQTT_HOST` is what enables MQTT. Leave `GPS_AVAILABLE` disabled.

For less local data, note the release-specific limits:

- `iso21434_enabled=false` would stop clause-based audit event records in embedders, although
  `_write_header()` may still create a header. Shipped V11.12 and V10.6 currently hard-code
  `iso21434_enabled=true`. A source change is needed to disable clause-based audit events in the
  shipped apps. It would not disable all other logging.
- `keep_telegram_files_local=false` would delete generated artifacts in `_remove_local_file()`, but
  shipped V11.12 and V10.6 currently force `keep_telegram_files_local=true`. A source change is
  needed for that removal mode.

Local-only mode removes external transmission; it does not make HELIX data-free. Minimising data
requires a code review to disable optional local databases, metrics, generated reports, snapshots,
and retention explicitly.

## Consent and retention

Before using HELIX on anyone but yourself, obtain informed consent. Tell participants what facial
metrics are computed, what generated files contain, whether images are created, whether calibration
or profiling is retained, whether Telegram/MQTT/GPS are used, who can access the host, and how data
will be deleted. Consent should cover any model-training or research reuse separately.

Recommended safeguards:

- Keep `.env`, `config.json`, `helix_session.key`, `*.db`, `*.log`, generated images, reports,
  `telegram_local_storage/`, and runtime evidence out of version control.
- Restrict filesystem permissions on the runtime directory and key file.
- Define retention schedules and delete generated artifacts when no longer needed; delete profiles
  and calibration when a driver stops using HELIX.
- Review Telegram/MQTT destinations and GPS recipients before enabling them.
- Revoke any exposed token or credential and remove it from Git history; simply deleting it from
  the latest commit is not enough.

See [SECURITY.md](../SECURITY.md) and [ARCHITECTURE.md](ARCHITECTURE.md).
