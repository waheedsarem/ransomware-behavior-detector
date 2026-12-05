# Security evaluation

## Test method

The evaluation uses real Watchdog events and an isolated directory and database for each trial. It creates the fixtures, starts monitoring, runs one labeled workload, and allows one second for event processing. A **high-risk alert** is the positive prediction. A suspicious-level alert can still appear in a run counted as negative.

The evaluation compares ordinary file edits, benign bulk activity, and two simulated suspicious patterns. Three trials of each workload were run on Windows with Python 3.12, Watchdog 6.0.0, and psutil 7.2.2. Each workload starts with at most 16 fixtures. All of the fixtures contain generated content.

## Default-rule results

| Workload | Label | High-risk alerts |
|---|---|---:|
| One ordinary edit | Benign | 0 of 3 |
| Bulk copy | Benign | 0 of 3 |
| Backup with staged file renames | Benign | 3 of 3 |
| Simulated write and rename burst | Suspicious | 3 of 3 |
| Simulated write and entropy burst | Suspicious | 3 of 3 |

| Metric | Result |
|---|---:|
| True positives / false negatives | 6 / 0 |
| False positives / true negatives | 3 / 6 |
| Recall | 100% |
| Precision | 66.7% |
| False-positive rate | 33.3% |
| Median true-positive time to alert | 299.9 ms |
| Mean process CPU usage during trials | 14.88% of one logical CPU |
| Peak observed process memory | 25.71 MiB RSS |
| Largest rise from pre-workload process memory | 0.18 MiB RSS |

CPU and memory cover the evaluation process, which includes the monitor, fixture operations, and metric collection. The Flask server and browser were outside these measurements. Alert latency runs from the start of a workload to the triggering event's recorded timestamp. These small synthetic tests measure the prototype on this workload.

## Threshold sensitivity

The backup run earned the same four points as the write-and-rename burst. Raising the high-risk threshold to five requires all three equally weighted signals in the same window. In the second set of 15 trials, the stricter threshold produced zero high-risk alerts. It avoided all three backup false positives and missed all six simulated suspicious runs.

To reproduce the comparison in PowerShell, create a rules override and run the evaluation again.

```powershell
'{"high_score": 5}' | Set-Content -Encoding ascii .\strict-rules.json
.\.venv\Scripts\python.exe -m detector.evaluate --rules .\strict-rules.json --repeats 3
```

## Limitations

- Legitimate backups and other bulk operations can combine several rules. Entropy is also high for some compressed and binary files.
- Sampling reads the first 4 KiB of each eligible file. Changes beyond that prefix can escape the entropy rule, and an early event can arrive while a file is still being written. A file needs a readable earlier sample for the detector to calculate a change.
- Activity below the thresholds or outside the selected folder can go undetected. The filesystem observer provides file events and does not attribute them to a process.
- Initialization scans the selected directory before monitoring begins. Large trees increase startup time and the size of the in-memory sample cache. SQLite history grows as events accumulate.
- Alert scores indicate behavior that deserves investigation. The prototype provides alerts and a history of the observed activity. The controlled evaluation covers the coursework scenarios and should be extended before relying on the detector in a real environment.
