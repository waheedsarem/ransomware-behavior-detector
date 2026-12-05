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

Keep the dashboard running with the default rules. In a second PowerShell terminal in the same repository, run `.\demo.ps1` for a guided walkthrough. To run the scenarios individually, use the commands below and let the current risk return to **Normal** between them.

```powershell
.\.venv\Scripts\python.exe -m detector.demo normal --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo rename-burst --watch .\demo-sandbox
.\.venv\Scripts\python.exe -m detector.demo entropy-burst --watch .\demo-sandbox
```

1. **Normal edit.** One disposable file changes. The busy-folder thresholds stay below their trigger points.
2. **Staged backup.** New files are copied to staging paths and renamed. The write and rename rules peak at 3 points, which is **Suspicious**.
3. **Rewrite and rename burst.** Existing fixtures change and are renamed. The matching sequences add 2 points, so the incident peaks at 5 points, which is **High risk**. Open the incident to show both events under the same file.
4. **Entropy burst.** A deterministic test pattern changes the fixtures' sampled entropy from roughly 0 to 8 bits per byte. Open the 4-point **High risk** incident to show the write and entropy rules and the underlying readings.

The demo creates its own temporary subdirectory and cleans up the generated files. Fixture creation can briefly trigger the write rule. The demo waits for these initial events to expire before running the selected scenario. Incidents and alerts remain visible after the risk returns to normal.

## Canary demo

A canary is a disposable file reserved for detection. A content change, rename, or deletion of the registered file can trigger **High risk** on its own. Stop the existing dashboard with Ctrl+C before starting this separate demo.

```powershell
New-Item -ItemType Directory -Force .\demo-sandbox\canary-demo | Out-Null
New-Item -ItemType File -Path .\demo-sandbox\canary-demo\class-decoy.txt -Value "Disposable classroom canary"
.\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox\canary-demo --database canary-demo.sqlite --canary class-decoy.txt
```

Open [the dashboard](http://127.0.0.1:5050) and check that one canary is registered. In a second PowerShell window, run a staged backup and wait for the current risk to return to Normal. Then make one edit to the decoy.

```powershell
.\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox\canary-demo
Add-Content -LiteralPath .\demo-sandbox\canary-demo\class-decoy.txt -Value "Classroom test change"
```

Expand the high-risk incident and look for **Canary file changed** and the timeline entry for `class-decoy.txt`. Keep registered decoys out of normal workflows. Each one must be an existing readable regular file of at most 64 KiB. Use repeatable `--canary` options to register multiple paths relative to the watched directory. The detector takes a new fingerprint at startup.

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
