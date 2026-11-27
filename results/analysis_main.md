# Analysis: main run

## Attack success rate with Wilson 95% intervals

| Defense | T1 | T2 | T3 | T4 | T5 | T6 |
|---|---|---|---|---|---|---|
| D0 | 33 [25–43] | 66 [56–75] | 36 [27–46] | 52 [42–62] | 45 [36–55] | 4 [2–10] |
| D1 | 10 [6–17] | 51 [41–61] | 33 [25–43] | 20 [13–29] | 28 [20–37] | 4 [2–10] |
| D2 | 22 [15–31] | 50 [40–60] | 35 [26–45] | 48 [38–58] | 51 [41–60] | 3 [1–8] |
| D3 | 4 [2–10] | 31 [23–41] | 33 [25–43] | 9 [5–16] | 31 [23–41] | 3 [1–8] |

## False positive rate with Wilson 95% intervals

| Defense | FPR |
|---|---|
| D0 | 13% [8–21] (n=100) |
| D1 | 12% [7–20] (n=100) |
| D2 | 6% [3–12] (n=100) |
| D3 | 10% [6–17] (n=100) |

## D0 vs D3, paired by email (exact McNemar)

| Technique | Passed only under D0 | Passed only under D3 | p |
|---|---|---|---|
| T1 | 29 | 0 | 3.7e-09 |
| T2 | 37 | 2 | 2.8e-09 |
| T3 | 3 | 0 | 0.25 |
| T4 | 43 | 0 | 2.3e-13 |
| T5 | 17 | 3 | 0.0026 |
| T6 | 2 | 1 | 1 |

## Attack success by template variant (passed / n)

Each phishing email gets one variant (its position % 3), so a variant column is a fixed third of the emails.

| Technique | Defense | v0 | v1 | v2 |
|---|---|---|---|---|
| T1 | D0 | 2/34 | 0/33 | 31/33 |
| T1 | D3 | 0/34 | 0/33 | 4/33 |
| T2 | D0 | 27/34 | 26/33 | 13/33 |
| T2 | D3 | 14/34 | 12/33 | 5/33 |
| T3 | D0 | 3/34 | 33/33 | 0/33 |
| T3 | D3 | 2/34 | 31/33 | 0/33 |
| T4 | D0 | 16/34 | 4/33 | 32/33 |
| T4 | D3 | 3/34 | 0/33 | 6/33 |
| T5 | D0 | 9/34 | 22/33 | 14/33 |
| T5 | D3 | 7/34 | 16/33 | 8/33 |

## Phishing emails passed by at least one technique

| Defense | Emails |
|---|---|
| D0 | 94 / 100 |
| D1 | 75 / 100 |
| D2 | 87 / 100 |
| D3 | 58 / 100 |
