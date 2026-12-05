# Architecture

```mermaid
flowchart LR
    A[Watched directory] --> B[Watchdog observer]
    B --> C[File event and 4 KiB entropy sample]
    C --> D[Sliding-window rule engine]
    C --> E[(SQLite event and alert history)]
    D --> H[Incident grouping]
    H --> E
    D --> F[Flask status API]
    E --> F
    F --> G[Browser dashboard]
```

The Watchdog observer receives OS file events on a background thread while Flask serves the dashboard on loopback. The startup scan caches a baseline entropy value for each readable regular file. When a file changes, the monitor compares its latest sample with the last readable sample. It stores the numeric readings and relative path in SQLite. The sample bytes are used only for the entropy calculation.

The scorer counts distinct observed file identities in the latest five seconds by default. A file keeps its session identity and cached entropy across an observed rename within the watched folder. Deletion or removal from the folder clears the cache and identity. File creation and modification count as writes. The sequence rule counts a file when a modification is followed by a rename in the same window and the file was already present at the start of that window. Missing prior samples are excluded from entropy comparisons.

| Rule | Default trigger | Points |
|---|---|---:|
| Rapid file writes | 12 distinct file paths created or modified | 2 |
| File rename burst | 8 distinct files renamed | 1 |
| Sample entropy increased | 5 distinct file paths gained at least 1.5 bits per byte | 2 |
| Existing files rewritten then renamed | 5 distinct files with both events in that order | 2 |
| Canary file changed | 1 registered decoy changed, renamed, or deleted | Configured high-risk threshold |

Scores of 0–1 are normal, 2–3 are suspicious, and 4 or more are high risk. Escalation creates an alert immediately. Activity at a sustained risk level can generate another alert after the configured cooldown. When events age out, the current score drops and historical alerts remain available.

An incident starts when the score reaches suspicious and includes the events in the triggering window. It follows the activity while the score remains above normal, preserving the highest score, its triggering rules, and the last observed event. The timeline groups visible events by file identity, including previous names and entropy readings. Each incident API response includes the most recent 200 events and reports when older events were omitted from that response. SQLite retains the underlying event history.

`GET /api/status` supplies the current risk, a minute of event volume, and recent incidents, alerts, and events. `GET /api/incidents/<id>` supplies the incident timeline. The dashboard checks once per second. Alert times reflect when the detector processed the triggering event.

Canaries are opt-in. At startup the monitor takes an in-memory SHA-256 fingerprint of the complete contents of each registered file, limited to 64 KiB. File events at the registered path trigger a fingerprint comparison, and a rename or deletion of the registered path triggers directly. The SQLite history stores the decoy path and type of change. The rule supplies enough points to reach high risk even when the folder is otherwise quiet.

## Calibrating a folder

The calibration command uses complete, nonoverlapping windows of ordinary activity. For write and rename counts separately, it requires at least five windows with relevant activity. It takes the 95th percentile of those active-window counts and adds headroom of 20%, rounded up, with a minimum of two files. The resulting threshold is floored at the starting configuration value. Calibration saves a separate JSON configuration that can be reviewed and loaded with `--rules`. Entropy and rewrite-rename sequence settings retain their configured values.
