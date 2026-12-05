# Architecture

```mermaid
flowchart LR
    A[Watched directory] --> B[Watchdog observer]
    B --> C[File event and 4 KiB entropy sample]
    C --> D[Sliding-window rule engine]
    C --> E[(SQLite event and alert history)]
    D --> E
    D --> F[Flask status API]
    E --> F
    F --> G[Browser dashboard]
```

The Watchdog observer receives OS file events on a background thread while Flask serves the dashboard on loopback. The startup scan caches a baseline entropy value for each readable regular file. When a file changes, the monitor compares its latest sample with the last readable sample. It stores the numeric readings and relative path in SQLite. The sample bytes are used only for the entropy calculation.

The scorer counts distinct paths in the latest five seconds by default. Write counts include file creation and modification. Rename counts use the destination path. When a rename stays inside the watched folder, the monitor associates its next sample with the destination. Missing prior samples are excluded from the entropy comparison. Deletion events remove the corresponding cached sample.

| Rule | Default trigger | Points |
|---|---|---:|
| Rapid file writes | 12 distinct file paths created or modified | 2 |
| File rename burst | 8 distinct rename destinations | 2 |
| Sample entropy increased | 5 distinct file paths gained at least 1.5 bits per byte | 2 |

Scores of 0–1 are normal, 2–3 are suspicious, and 4 or more are high risk. Escalation creates an alert immediately. Activity at a sustained risk level can generate another alert after the configured cooldown. When events age out, the current score drops and historical alerts remain available.

`GET /api/status` supplies the current risk, a minute of event volume, and recent alerts and events. The dashboard checks once per second. The time shown on an alert is when the detector processed the triggering event. A person viewing the dashboard may see it after the next refresh.
