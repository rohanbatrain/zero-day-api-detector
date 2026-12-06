# Phase 1 Evaluation Summary

Generated: 2026-12-06T16:18:26.472995+00:00  
Model trained: 2026-12-06T16:18:22.488734+00:00  
Dataset: 10,000 normal / 50 anomalous requests  
Features: 38 in body (6) / url (5) / protocol (4) / behaviour (6) group(s)

## Headline metrics (threshold = top 99% of training scores)

| Metric | Value |
| --- | --- |
| Detection rate @ threshold | 100.0% |
| Precision | 0.3145 |
| Recall | 1.0000 |
| F1 | 0.4785 |
| False positive rate | 1.0900% |
| ROC-AUC | 1.0000 |
| Average precision | 1.0000 |
| KS statistic (normal vs anomalous scores) | 1.0000 (p = 0.00e+00) |

## Separation

- Normal mean score: **0.9108**
- Anomalous mean score: **1.0000**
- Normal p99 score: 0.9983
- Anomalous median score: 1.0000

## Component ablation (each at the same top-99% operating point)

| Signal | Precision | Recall | F1 | FP |
| --- | --- | --- | --- | --- |
| isolation_forest_only | 0.2424 | 0.6400 | 0.3516 | 100 |
| univariate_only | 0.3145 | 1.0000 | 0.4785 | 109 |
| hybrid | 0.3145 | 1.0000 | 0.4785 | 109 |

## Threshold sensitivity

| Percentile | Precision | Recall | F1 | FP |
| --- | --- | --- | --- | --- |
| 95 | 0.0847 | 1.0000 | 0.1562 | 540 |
| 99 | 0.3145 | 1.0000 | 0.4785 | 109 |
| 99.5 | 0.4854 | 1.0000 | 0.6536 | 53 |
| 99.9 | 0.8197 | 1.0000 | 0.9009 | 11 |

## Seed stability

- F1 across seeds [7, 21, 42]: mean 0.4895, std 0.0081 (CV 0.0165)
- Mean detection rate: 100.0%

## Top separating features

| Feature | Normal mean | Anomaly mean | Effect size (std) |
| --- | --- | --- | --- |
| `json_max_array_len` | 0.0 | 2140.18 | 2140180000000.0 |
| `method_other` | 0.0 | 0.04 | 40000000.0 |
| `json_bool_ratio` | 0.0 | 0.0057 | 5714285.714 |
| `json_array_ratio` | 0.0 | 0.0031 | 3098553.411 |
| `json_max_string_len` | 9.2875 | 32454.16 | 2818.194 |
| `body_bytes` | 39.3016 | 52784.84 | 1013.454 |
| `json_num_nodes` | 1.9278 | 2356.58 | 971.44 |
| `bytes_per_min` | 2113.3573 | 330114.0192 | 203.864 |
| `json_num_keys` | 1.4929 | 215.9 | 107.987 |
| `req_per_min` | 5.1549 | 354.4246 | 92.077 |
| `error_rate` | 0.0101 | 0.1448 | 23.383 |
| `header_bytes` | 347.4238 | 1654.28 | 19.905 |
| `query_length` | 2.0624 | 68.06 | 14.573 |
| `json_depth` | 0.4349 | 5.92 | 11.064 |
| `unique_paths_1m` | 2.5517 | 12.7098 | 10.452 |
