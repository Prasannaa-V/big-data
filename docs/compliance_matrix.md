# Compliance Matrix Against Review PDF

Source reviewed:
- Big_data review 1 final.pdf
- Big_data_review_1_final.txt

Date: 2026-04-08

## Objective Coverage (Section 3)

| ID | Requirement from PDF | Status | Evidence in project | Notes / Gap |
|---|---|---|---|---|
| 3.1 | Real-time security event ingestion pipeline with Kafka topics, throughput, reliability | Covered | config/settings.py, kafka_setup/create_topics.py, producers/synthetic_event_generator.py | Structured topics and producer path implemented. |
| 3.2 | Spark Structured Streaming processing and feature extraction with windowed features | Covered | spark_streaming/stream_processor.py, spark_streaming/feature_extraction.py | Sliding-window features for brute force, DoS, port scan, web scan, privilege escalation. |
| 3.3 | Explainable real-time intrusion detection; optional anomaly/ML | Covered (project scope) | spark_streaming/intrusion_detection.py, spark_streaming/anomaly_detection.py, spark_streaming/supervised_detection.py, analytics/ml_benchmark.py | Explainable rule engine + z-score anomaly + optional supervised scoring path are implemented. |
| 3.4 | Closed-loop auto-mitigation (detect -> respond) | Covered | spark_streaming/stream_processor.py, mitigation/mitigation_consumer.py, mitigation/playbooks.py | Alerts and mitigation actions emitted and consumed automatically. |
| 3.5 | Playbooks and detailed audit trail with outcomes/timestamps | Covered | mitigation/playbooks.py, mitigation/enforcement.py | Audit to local JSONL and Kafka audit_log topic implemented. |
| 3.6 | Fault tolerance and reliability: replay, checkpointing, controlled offsets | Covered (project scope) | spark_streaming/stream_processor.py, mitigation/mitigation_consumer.py, tests/test_mitigation_reliability.py, tests/test_stream_recovery.py | Spark checkpoints, controlled offsets, and restart-lock protection are implemented and validated. End-to-end exactly-once semantics are still not guaranteed. |
| 3.7 | Performance and detection effectiveness evaluation including precision/recall | Covered (project scope) | analytics/analyze_results.py, tests/integration_test.py | Throughput + detection metrics now include IP-level and event-level precision/recall/F1/accuracy. |

## Literature Survey Gap Coverage (Section 2)

| Gap Theme from Survey | Status | Evidence | Remaining work |
|---|---|---|---|
| Prior work often batch/offline, no end-to-end streaming | Covered | kafka + spark streaming pipeline with run.sh orchestration | - |
| Generic Kafka/Spark, not cyber-defense specific | Covered | attack-focused features and rules in spark_streaming/feature_extraction.py + intrusion_detection.py | - |
| No auto-mitigation in prior pipelines | Covered | mitigation consumer + playbooks + enforcement path | - |
| No auditability / traceability | Covered | mitigation/enforcement.py writes audit entries and publishes audit topic | - |
| Limited anomaly detection | Partially covered | spark_streaming/anomaly_detection.py z-score stream anomaly | Could add richer unsupervised model families and calibration workflow. |
| Limited reliability discussion | Partially covered | Spark checkpointing + manual consumer commits | Could add stronger delivery semantics and recovery tests across crash scenarios. |
| Mitigation often manual / no SOAR-style loop | Partially covered | mitigation/enforcement.py webhook callback to external SOAR/SIEM | Deeper bidirectional SOAR orchestration policies are still limited. |
| Missing model drift/online learning | Partially covered | analytics/drift_monitor.py baseline + PSI drift checks + retraining trigger | Automated in-stream adaptation/retraining is still not implemented. |
| Limited supervised ML benchmarking on open IDS datasets | Partially covered | analytics/ml_benchmark.py train/eval + metrics artifacts | Needs curated dataset ingestion package and comparative multi-model benchmarks. |

## Changes Implemented In This Pass

1. Controlled consumer offset management + reliability tests
- File: mitigation/mitigation_consumer.py
- File: tests/test_mitigation_reliability.py
- Change: switched to manual commits (enable_auto_commit=False), added commit-after-success flow, and added unit tests for commit/no-commit scenarios.
- Why: aligns better with objective 3.6 reliability requirement.

2. Detection effectiveness metrics in analytics
- File: analytics/analyze_results.py
- Change: added IP-level metrics plus event-level TP/FP/TN/FN, precision, recall, F1, and accuracy.
- Why: strengthens objective 3.7 evaluation requirement.

3. Supervised ML benchmark utility
- File: analytics/ml_benchmark.py
- Change: added labeled CSV training/evaluation pipeline using RandomForest with confusion matrix and persisted artifacts.
- Why: addresses literature gap around supervised benchmark evaluation.

4. Drift monitoring workflow
- File: analytics/drift_monitor.py
- Change: added baseline generation and PSI-based drift checks for streaming event distributions.
- Why: addresses model-drift gap with a practical operational workflow.

5. SOAR/SIEM webhook integration
- File: config/settings.py
- File: mitigation/enforcement.py
- Change: optional webhook callback for mitigation execution events with token-based auth support.
- Why: closes core integration gap for external orchestration pipelines.

## Verification Snapshot

- Unit tests: 68 passed
- Command run: /home/prasannaa/Projects/big data/.venv/bin/python -m pytest tests/ -q

## Open Compliance Gaps (High Priority)

1. Add crash/restart chaos testing across full Docker stack with checkpoint/offset assertions.
2. Expand SOAR integration with bidirectional case lifecycle/state sync.
3. Add multi-model supervised benchmarking across public IDS datasets.
