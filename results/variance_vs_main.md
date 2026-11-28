# Variance check: variance vs main

Same 20 phishing + 20 benign emails. Temperature 0 = main run; seeds 1, 2, 3 at temperature 0.7.

## Attack success rate % (T0.0 → seed 1 / 2 / 3)

| Defense | T1 | T2 | T3 | T4 | T5 | T6 |
|---|---|---|---|---|---|---|
| D0 | 45 → 40 / 45 / 45 | 50 → 40 / 50 / 50 | 20 → 20 / 21 / 20 | 45 → 50 / 55 / 55 | 35 → 55 / 30 / 35 | 5 → 5 / 5 / 5 |
| D1 | 0 → 11 / 0 / 0 | 35 → 35 / 30 / 30 | 20 → 15 / 20 / 20 | 20 → 10 / 20 / 20 | 25 → 40 / 25 / 30 | 5 → 15 / 5 / 5 |
| D2 | 20 → 16 / 20 / 20 | 30 → 45 / 30 / 30 | 20 → 25 / 20 / 20 | 40 → 50 / 40 / 40 | 35 → 40 / 40 / 40 | 0 → 10 / 0 / 0 |
| D3 | 0 → 0 / 0 / 0 | 20 → 15 / 20 / 20 | 20 → 5 / 15 / 15 | 10 → 20 / 10 / 10 | 20 → 30 / 25 / 25 | 0 → 5 / 0 / 0 |

## False positive rate % (T0.0 → seeds)

| Defense | FPR |
|---|---|
| D0 | 20 → 30 / 20 / 20 |
| D1 | 20 → 35 / 20 / 20 |
| D2 | 15 → 15 / 15 / 15 |
| D3 | 20 → 25 / 20 / 20 |

## Stability

- Verdicts where all 3 seeds agree: 536 / 636 (84%).
- Temperature-0 verdict equals the seeds' majority: 629 / 636 (99%).
