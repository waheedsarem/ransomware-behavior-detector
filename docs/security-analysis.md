# Security evaluation

## Test method

The evaluation uses real Watchdog events and an isolated directory and database for each trial. It creates the fixtures, starts monitoring, runs one labeled workload, and allows one second for event processing. A **high-risk alert** is the positive prediction. A suspicious-level alert can still appear in a run counted as negative.

The evaluation compares ordinary file edits, benign bulk activity, and two simulated suspicious patterns. Three trials of each workload were run on Windows with Python 3.12, Watchdog 6.0.0, and psutil 7.2.2. Each workload starts with at most 16 fixtures. All of the fixtures contain generated content.

## Default-rule results

| Workload | Label | Previous scoring | Current scoring |
|---|---|---:|---:|
| One ordinary edit | Benign | 0 of 3 | 0 of 3 |
| Bulk copy | Benign | 0 of 3 | 0 of 3 |
| Backup with staged file renames | Benign | 3 of 3 | 0 of 3 |
| Simulated write and rename burst | Suspicious | 3 of 3 | 3 of 3 |
| Simulated write and entropy burst | Suspicious | 3 of 3 | 3 of 3 |

| Metric | Previous scoring | Current scoring |
|---|---:|---:|
| True positives / false negatives | 6 / 0 | 6 / 0 |
| False positives / true negatives | 3 / 6 | 0 / 9 |
| Recall | 100% | 100% |
| Precision | 66.7% | 100% |
| False-positive rate | 33.3% | 0% |
| Median true-positive time to alert | 307.1 ms | 276.2 ms |
| Mean process CPU usage during trials | 19.01% | 17.99% |
| Peak observed process memory | 25.82 MiB RSS | 26.11 MiB RSS |
| Largest rise from pre-workload process memory | 0.27 MiB RSS | 0.13 MiB RSS |

CPU percentages are relative to one logical CPU. CPU and memory cover the evaluation process, including the monitor, fixture operations, and metric collection. The Flask server and browser were outside these measurements. Alert latency runs from workload onset to the triggering event's recorded timestamp. The 30 runs measure these specific synthetic workloads, and the observed latency difference is too small a sample to establish a general speed improvement.

## Effect of file correlation

The backup and simulated write-and-rename burst both produced writes and renames. Under the current scoring rules, staged backup files are created in the same window, so their writes and renames add up to 3 points. The simulated burst contains modifications and later renames of pre-existing files with matching identities, which adds another 2 points. The 4-point threshold stays unchanged. Entropy changes can also supply the points needed for a high-risk alert.

To reproduce the previous scoring on these workloads with the current monitor, set the old rename weight and raise the correlation trigger above the number of fixtures. Then compare with the defaults.

```powershell
'{"rename_weight": 2, "rewrite_rename_files": 1000}' | Set-Content -Encoding ascii .\previous-rules.json
.\.venv\Scripts\python.exe -m detector.evaluate --rules .\previous-rules.json --repeats 3
.\.venv\Scripts\python.exe -m detector.evaluate --repeats 3
```

## Canary comparison

The same three workloads were run three times per mode. Both modes started with the same disposable decoy. The enabled mode registered it with the monitor.

| Workload | High-risk alerts without canary | High-risk alerts with canary |
|---|---:|---:|
| Staged backup leaves decoy intact | 0 of 3 | 0 of 3 |
| One edit changes the decoy | 0 of 3 | 3 of 3 |
| Entropy burst touches other files only | 3 of 3 | 3 of 3 |

The decoy-only edits had a median time to alert of 4.5 ms with registration enabled. The disabled runs produced no high-risk alert in the one-second observation period, so there is no corresponding latency. The entropy bursts that left the decoy intact used the existing write and entropy rules. Latency here measures detection in the local process. The dashboard refreshes separately.

```powershell
.\.venv\Scripts\python.exe -m detector.evaluate --compare-canary --repeats 3
```

## Limitations

- Legitimate backups and other bulk operations can combine several rules. Entropy is also high for some compressed and binary files.
- Session identities depend on observing the relevant file events. Replacements, moves outside the watched directory, and events the operating system does not deliver can break a sequence. Benign workloads that rewrite existing files and rename them can still trigger high risk.
- Calibration describes the activity recorded at setup time. An unrepresentative baseline can raise the write or rename threshold too far. Use a fresh recording if the folder's ordinary workload changes.
- Canary detection depends on live file events and a readable file for fingerprint comparisons. Legitimate changes to a registered decoy can trigger high risk. Startup takes a fresh fingerprint, so changes made while monitoring was stopped are outside this check.
- Sampling reads the first 4 KiB of each eligible file. Changes beyond that prefix can escape the entropy rule, and an early event can arrive while a file is still being written. A file needs a readable earlier sample for the detector to calculate a change.
- Activity below the thresholds or outside the selected folder can go undetected. The filesystem observer provides file events and does not attribute them to a process.
- Initialization scans the selected directory before monitoring begins. Large trees increase startup time and the size of the in-memory sample cache. SQLite history grows as events accumulate.
- Alert scores indicate behavior that deserves investigation. The prototype provides alerts and a history of the observed activity. The controlled evaluation covers the coursework scenarios and should be extended before relying on the detector in a real environment.
