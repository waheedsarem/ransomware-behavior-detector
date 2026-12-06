# Ransomware Behavior Detector

A Python project that monitors a Windows folder and explains suspicious file activity in a local dashboard. It tracks rapid writes, renames of existing files, increases in file entropy, and changes to registered decoy files.

## 1. Set up the project

You need Windows, PowerShell, and Python 3.11 or newer. If you already have the repository, open its folder in PowerShell. For a fresh checkout, run:

```powershell
git clone https://github.com/waheedsarem/ransomware-behavior-detector.git
cd ransomware-behavior-detector
```

From the repository folder, create a virtual environment, install the dependencies, and make a folder for disposable test files:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force .\demo-sandbox | Out-Null
```

You only need to create the environment and install the dependencies once per checkout.

## 2. Start the dashboard

1. In **Terminal 1**, start the monitor and leave the terminal running:

   ```powershell
   .\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox
   ```

2. Open [http://127.0.0.1:5050](http://127.0.0.1:5050/) in Chrome. Check for **Monitoring live** and confirm the displayed path ends in `demo-sandbox`.
3. Open **Terminal 2** in the same repository folder. Use it for the test commands below. Press **Ctrl+C** in Terminal 1 when you want to stop monitoring.

If port 5050 is busy, add `--port 5051` to the startup command and open [port 5051](http://127.0.0.1:5051/). The default SQLite history file is `events.sqlite`. Keep the database outside the watched folder. When testing a different folder, choose a separate history file with `--database`.

## 3. Test the four classroom scenarios

Use the default rules for the scores below. For a guided demo, run `.\demo.ps1` in Terminal 2 and press **Enter** at each prompt. To test manually, run the following commands **one at a time**, waiting until **Current risk** returns to **Normal** before the next test.

### 3.1 Normal edit

```powershell
.\.venv\Scripts\python.exe -m detector.demo normal --watch .\demo-sandbox
```

Check **Event history** for the test file. This run should add no new alert.

### 3.2 Suspicious staged backup

```powershell
.\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox
```

Open the **Suspicious** incident. The demo creates new files and renames them. The write and rename rules can add up to **3 points**.

### 3.3 High-risk rewrite and rename

```powershell
.\.venv\Scripts\python.exe -m detector.demo rename-burst --watch .\demo-sandbox
```

Open the **High risk** incident. The demo changes existing test files and then renames them. The incident should peak at **5 points**. Expand it to see the modification and rename under the same file.

### 3.4 High-risk entropy change

```powershell
.\.venv\Scripts\python.exe -m detector.demo entropy-burst --watch .\demo-sandbox
```

Open the **4-point High risk** incident. Look for **Rapid file writes** and **Sample entropy increased**. The test data changes the sampled entropy from about 0 to 8 bits per byte.

The demo creates and cleans up disposable files. Preparing a batch can briefly trigger the write rule. The script waits for those setup events to leave the five-second scoring window before running the selected workload. **Incidents** retains the result after the live score returns to Normal.

## 4. Test a canary file

A canary is a disposable decoy. One content change, rename, or deletion can trigger High risk by itself.

1. Stop the dashboard in Terminal 1 with **Ctrl+C**. In that same terminal, create a separate demo folder, create the decoy if it is missing, and start the monitor with the decoy registered:

   ```powershell
   New-Item -ItemType Directory -Force .\demo-sandbox\canary-demo | Out-Null
   $decoy = '.\demo-sandbox\canary-demo\class-decoy.txt'
   if (!(Test-Path -LiteralPath $decoy)) {
       New-Item -ItemType File -Path $decoy -Value 'Disposable classroom canary' | Out-Null
   }
   .\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox\canary-demo --database canary-demo.sqlite --canary class-decoy.txt
   ```

2. Refresh the dashboard. It should show **1 registered canary file**.
3. In Terminal 2, run the staged backup and wait for Current risk to return to Normal. The backup leaves the decoy intact:

   ```powershell
   .\.venv\Scripts\python.exe -m detector.demo backup --watch .\demo-sandbox\canary-demo
   ```

4. Edit just the decoy in Terminal 2:

   ```powershell
   Add-Content -LiteralPath .\demo-sandbox\canary-demo\class-decoy.txt -Value 'Classroom test change'
   ```

5. Expand the new **High risk** incident. Look for **Canary file changed** and the timeline entry for `class-decoy.txt`.

A registered decoy must be an existing readable file of at most 64 KiB. Use one `--canary` option per file, with paths relative to the watched folder. The detector takes a fresh fingerprint at startup.

## 5. Test folder calibration

Calibration measures ordinary activity and recommends write and rename thresholds. Stop the dashboard first so you can restart it with the resulting settings.

1. Start a 60-second capture. Use a fresh output filename if `baseline-rules.json` already exists:

   ```powershell
   .\.venv\Scripts\python.exe -m detector.calibrate --watch .\demo-sandbox --duration 60 --output .\baseline-rules.json
   ```

2. While it runs, do ordinary work in the test folder, such as creating and editing disposable files at intervals. Each signal needs at least five active windows to recommend a threshold. Sparse activity keeps that signal's existing threshold.
3. Load the generated settings and check the thresholds displayed on the dashboard:

   ```powershell
   .\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox --rules .\baseline-rules.json
   ```

For the classroom scores in Step 3, start the dashboard without `--rules`. See [rules.example.json](rules.example.json) for the defaults.

## 6. Run automated checks

From the repository folder, run:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m detector.evaluate --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --compare-canary --repeats 3
```

The unit test command should end with **OK**. The evaluations create their own temporary test folders and print JSON results, including which workloads generated high-risk alerts and how long detection took. The canary comparison runs the same workloads with canary monitoring enabled and disabled.

See [Architecture](docs/architecture.md) for how the detector works and [Security evaluation](docs/security-analysis.md) for the measured results and limitations.
