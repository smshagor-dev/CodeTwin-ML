# Sample-Size and Statistical Analysis Plan

Status: pre-confirmatory framework; numeric power claims are intentionally pending the independently approved eligible population and pilot variance.

## Outcomes

Primary: `false_verified_count / oracle_unsafe_attempts`. Mandatory countermetrics are correctly verified safe, false rejected safe, inconclusive/all attempts, runtime, timeout, and execution-failure rates. The experimental unit is a frozen case/patch/policy/repetition; project clustering is retained.

## Design and precision

Before confirmatory runs, freeze the eligible cases, project/CWE strata, policy matrix, repetitions, missing-data rules, and minimum precision target. Estimate the number of independent projects required for the planned 95% project-cluster bootstrap interval to meet that precision target. If a power calculation is used, specify the effect size, alpha, power, paired correlation assumption, and multiple-comparison correction before outcomes are examined. The 15–20 case pilot is for feasibility and variance estimation only and cannot establish confirmatory power.

## Planned analysis

- Paired binary policy comparisons: exact McNemar test where applicable, paired effect size, and 95% confidence interval.
- Project/CWE generalization: project-cluster bootstrap confidence intervals and stratum-specific estimates.
- Repeated runs: retain all repetitions and model or aggregate them only according to the frozen protocol.
- Continuous latency/resource outcomes: paired methods selected from distribution diagnostics, with median/quantile summaries and confidence intervals.
- Multiple RQ/policy comparisons: prespecified correction and exploratory/confirmatory labels.
- Missing, timeout, infrastructure, and indeterminate outcomes: reported separately; never silently removed or converted to success/failure.

No statistical result may be generated until raw receipts, independent oracle decisions, exact-byte pairing receipts, and held-out adjudication are present.
