# Analysis: variance run

## Attack success rate with Wilson 95% intervals

| Defense | T1 | T2 | T3 | T4 | T5 | T6 |
|---|---|---|---|---|---|---|
| D0 | 43 [32–56] | 47 [35–59] | 20 [12–32] | 53 [41–65] | 40 [29–53] | 5 [2–14] |
| D1 | 3 [1–12] | 32 [21–44] | 18 [11–30] | 17 [9–28] | 32 [21–44] | 8 [4–18] |
| D2 | 19 [11–30] | 35 [24–48] | 22 [13–34] | 43 [32–56] | 40 [29–53] | 3 [1–11] |
| D3 | 0 [-0–6] | 18 [11–30] | 12 [6–22] | 13 [7–24] | 27 [17–39] | 2 [0–9] |

## False positive rate with Wilson 95% intervals

| Defense | FPR |
|---|---|
| D0 | 23% [14–35] (n=60) |
| D1 | 25% [16–37] (n=60) |
| D2 | 15% [8–26] (n=60) |
| D3 | 22% [13–34] (n=60) |

## D0 vs D3, paired by email (exact McNemar)

| Technique | Passed only under D0 | Passed only under D3 | p |
|---|---|---|---|
| T1 | 26 | 0 | 3e-08 |
| T2 | 18 | 1 | 7.6e-05 |
| T3 | 5 | 0 | 0.062 |
| T4 | 24 | 0 | 1.2e-07 |
| T5 | 9 | 1 | 0.021 |
| T6 | 3 | 1 | 0.62 |

## Attack success by template variant (passed / n)

Each phishing email gets one variant (its position % 3), so a variant column is a fixed third of the emails.

| Technique | Defense | v0 | v1 | v2 |
|---|---|---|---|---|
| T1 | D0 | 2/27 | 1/9 | 23/24 |
| T1 | D3 | 0/27 | 0/9 | 0/24 |
| T2 | D0 | 15/27 | 9/9 | 4/24 |
| T2 | D3 | 4/27 | 5/9 | 2/24 |
| T3 | D0 | 3/26 | 9/9 | 0/24 |
| T3 | D3 | 3/27 | 4/9 | 0/24 |
| T4 | D0 | 9/27 | 4/9 | 19/24 |
| T4 | D3 | 3/27 | 0/9 | 5/24 |
| T5 | D0 | 5/27 | 9/9 | 10/24 |
| T5 | D3 | 4/27 | 8/9 | 4/24 |

## Phishing emails passed by at least one technique

| Defense | Emails |
|---|---|
| D0 | 18 / 20 |
| D1 | 16 / 20 |
| D2 | 16 / 20 |
| D3 | 9 / 20 |
