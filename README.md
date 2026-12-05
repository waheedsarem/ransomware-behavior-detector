# Ransomware Behavior Detector

A Windows-tested Python prototype that watches a directory, explains bursts of unusual file activity, and displays alerts in a local Flask dashboard. It combines rapid writes, rename bursts, and increases in sampled file entropy.

## Start on Windows

Use Python 3.11 or newer. Run these commands in PowerShell from the repository folder.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force .\demo-sandbox
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox
```

Open [the local dashboard](http://127.0.0.1:5050). The monitor watches the selected folder and its subfolders. Use Ctrl+C to stop it.

The SQLite history defaults to `events.sqlite` in the working directory. Keep it outside the watched folder and use a separate database for each monitored directory. Use `--database` to choose a different file or `--port` to select another local port, for example `--port 5051` if port 5050 is already in use.

## Classroom demo

Keep the dashboard running. In a second PowerShell terminal in the same repository, run these commands individually and let the current risk return to **Normal** between scenarios.

```powershell
.\.venv\Scripts\python.exe -m detector.demo normal --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo entropy-burst --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo rename-burst --watch .\demo-sandbox
```

1. **Normal edit.** One disposable file changes. The busy-folder thresholds stay below their trigger points.
2. **Entropy burst.** Sixteen fixtures start with one repeated byte. A deterministic test pattern replaces their contents, changing the sampled entropy from roughly 0 to 8 bits per byte. Expand the high-risk alert to show the write and entropy rules.
3. **Rename burst.** The simulator updates and renames its own fixtures. Expand the high-risk alert to show the write and rename rules.

The demo creates its own temporary subdirectory and cleans up the generated files. Fixture creation can briefly trigger the write rule. The demo waits for these initial events to expire before running the selected scenario. Recent alerts remain visible after the risk returns to normal.

## Rules and evaluation

`rules.example.json` shows the default thresholds. Pass `--rules path\to\rules.json` to the monitor, demo, or evaluation command to override them. Omitted settings use the defaults.

To adapt the write and rename thresholds to a busy folder, measure its normal activity first. Use the folder normally during the recording and save the generated rules outside it.

```powershell
.\.venv\Scripts\python.exe -m detector.calibrate --watch .\demo-sandbox --duration 60 --output .\baseline-rules.json
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox --rules .\baseline-rules.json
```

Calibration uses five or more active windows per signal. When a signal has too little data, its current threshold carries over. Use the default rules for the classroom demo so its examples produce the documented scores.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m detector.evaluate --repeats 3
```

The evaluation runs labeled workloads in temporary directories and prints JSON with per-trial outcomes, accuracy, alert latency, CPU usage, and memory usage. See [Architecture](docs/architecture.md) for the scoring model and [Security evaluation](docs/security-analysis.md) for measured results and limitations.
