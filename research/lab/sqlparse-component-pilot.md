# Observed sqlparse upstream component pilot (2026-11-26)

Executed the exact before/after regex expressions from upstream [fix 8238a9e](https://github.com/andialbrecht/sqlparse/commit/8238a9e450ed1524e40cb3a8b0b3c00606903aeb), whose patch was inspected via GitHub. This is a bounded local component microbenchmark, not an execution of either complete pinned source tree. No remote service was targeted. Nine alternating-order repetitions per condition yielded 72 timing measurements; six ordinary functional controls matched for both versions. Median timings are descriptive and hardware-dependent.

| Condition | Before median (ns) | After median (ns) |
|---|---:|---:|
| 4 | 5869 | 1883 |
| 8 | 101684 | 5528 |
| 12 | 1713590 | 12038 |
| 16 | 27108493 | 23145 |

Reproduce locally with Python: `python research/lab/sqlparse_regex_pilot.py`. Raw observed samples: [receipt](../protocol/sqlparse-component-observed-2026-11-26.json). No external dependencies or Docker were used in this measurement.

Do not treat this as an admitted Vul4Py case, full-project functional test, independent security oracle, CodeTwin baseline/candidate observation, or publication-grade result. Docker is unavailable and direct GitHub cloning failed in the execution runtime. Full paired experiment and independent audit remain outstanding. Prior lab adapter and staging tests are committed; their runtime validation is not established by this measurement.
