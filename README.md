# Autonomous Cyber-Defense System
### Real-Time Intrusion Detection and Auto-Mitigation

A Big Data Analytics project that implements a real-time cyber-defense pipeline using **Apache Kafka**, **Apache Spark Structured Streaming**, and **Flask**. The system ingests security events, detects intrusions via windowed threshold-based rules, and automatically mitigates threats by blocking IPs and applying rate limits.

---

## Architecture

```
┌────────────────────┐
│  Event Producers   │
│  (Synthetic /      │──────►  Kafka Topic: security_events  (3 partitions)
│   Log Parser)      │
└────────────────────┘
                                        │
                                        ▼
                          ┌──────────────────────────┐
                          │  Spark Structured         │
                          │  Streaming Engine          │
                          │                            │
                          │  ┌──────────────────────┐  │
                          │  │ Feature Extraction    │  │
                          │  │ (windowed aggregates) │  │
                          │  └──────────┬───────────┘  │
                          │             ▼              │
                          │  ┌──────────────────────┐  │
                          │  │ Intrusion Detection   │  │
                          │  │ (threshold rules)     │  │
                          │  └──────────┬───────────┘  │
                          └─────────────┼──────────────┘
                                        │
                           ┌────────────┼────────────┐
                           ▼                         ▼
              Kafka: alerts (2 part)    Kafka: mitigation_actions (2 part)
                           │                         │
                           ▼                         ▼
              ┌─────────────────┐       ┌─────────────────────┐
              │  Flask Dashboard │       │  Mitigation Service  │
              │  (Real-time UI)  │       │  (Playbooks +        │
              │  localhost:5000  │       │   Enforcement Engine) │
              └─────────────────┘       └──────────┬──────────┘
                                                   │
                                          ┌────────┼────────┐
                                          ▼        ▼        ▼
                                      Blocklist  Rate     Audit Log
                                       (JSON)   Limits    (JSONL + Kafka)
```

## Attack Types Detected

| Attack            | Feature                       | Window   | Threshold | Severity |
|-------------------|-------------------------------|----------|-----------|----------|
| Brute Force       | Failed logins per IP          | 60s      | ≥ 5       | HIGH     |
| DoS / Flooding    | Requests per IP               | 10s      | ≥ 100     | CRITICAL |
| Port Scan         | Unique dest ports per IP      | 30s      | ≥ 10      | MEDIUM   |
| Web Scan (404s)   | HTTP 404 count per IP         | 60s      | ≥ 20      | MEDIUM   |
| Privilege Escalation | Sensitive endpoint accesses | 120s     | ≥ 3       | CRITICAL |

### Adaptive & ML-style Enhancements

- **Dynamic thresholding:** DoS and brute-force detection now support window-level adaptive thresholds based on moving baseline statistics.
- **Unsupervised anomaly scoring:** A streaming z-score detector flags unknown anomalies as `anomaly_unknown` when request behavior deviates strongly from baseline.
- **Detection traceability:** Alerts/mitigations include metadata fields such as `detection_mode`, `dynamic_threshold`, and `anomaly_score`.

## Tech Stack

| Component         | Technology                              |
|-------------------|-----------------------------------------|
| Message Broker    | Apache Kafka 7.5.0 (Confluent)          |
| Stream Processing | Apache Spark 4.1.1 (Structured Streaming) |
| Detection Engine  | PySpark windowed aggregations + rules   |
| Mitigation        | Python enforcement engine + playbooks   |
| Dashboard         | Flask 3.x + Chart.js 4.x (auto-polling) |
| Infrastructure    | Docker Compose                          |
| Language          | Python 3.x                              |
| Testing           | pytest + integration test suite         |

## Project Structure

```
big data/
├── config/
│   ├── __init__.py
│   └── settings.py              # Central configuration & thresholds
├── kafka_setup/
│   ├── __init__.py
│   └── create_topics.py         # Kafka topic creation with retry logic
├── producers/
│   ├── __init__.py
│   ├── synthetic_event_generator.py  # Generates 5 attack types + normal traffic
│   ├── log_parser.py            # Multi-format log parser (Apache, auth, CSV, JSON)
│   └── json_formatter.py        # Canonical 13-field event schema normalizer
├── spark_streaming/
│   ├── __init__.py
│   ├── stream_processor.py      # Main Spark pipeline orchestrator
│   ├── feature_extraction.py    # Windowed feature aggregations
│   └── intrusion_detection.py   # Threshold-based detectors + output formatters
├── mitigation/
│   ├── __init__.py
│   ├── playbooks.py             # Attack response playbooks
│   ├── enforcement.py           # IP blocklist, rate limiting, audit engine
│   └── mitigation_consumer.py   # Kafka consumer → playbook → enforcement
├── monitoring/
│   ├── __init__.py
│   └── dashboard.py             # Flask real-time dashboard (port 5000)
├── analytics/
│   └── analyze_results.py       # Post-run analytics & visualization
├── tests/
│   ├── __init__.py
│   ├── test_json_formatter.py   # Unit tests for event schema normalizer
│   ├── test_log_parser.py       # Unit tests for multi-format log parser
│   ├── test_playbooks.py        # Unit tests for mitigation playbooks
│   ├── test_enforcement.py      # Unit tests for enforcement engine
│   ├── test_spark_kafka.py      # PySpark + Kafka connectivity smoke test
│   └── integration_test.py      # Full end-to-end pipeline validation
├── data/
│   ├── blocklist.json           # Active IP blocklist (auto-generated)
│   ├── rate_limits.json         # Active rate limits (auto-generated)
│   ├── audit_log.jsonl          # Audit trail (auto-generated)
│   └── checkpoints/             # Spark streaming checkpoints
├── docker-compose.yml           # Zookeeper + Kafka + Spark infrastructure
├── requirements.txt             # Python dependencies
├── run.sh                       # Master launcher script
├── .gitignore
└── README.md
```

## Prerequisites

- **Docker** & **Docker Compose** (v2+)
- **Python 3.11+** with `venv`
- **Java 17** (OpenJDK) — required by PySpark
- ~2 GB free RAM for Kafka + Spark containers

## Quick Start

### 1. Clone & Setup

```bash
cd "/home/prasannaa/Projects/big data"

# Create virtual environment
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Start Infrastructure

```bash
# Start Kafka + Spark containers
docker compose up -d

# Wait ~15s, then create topics
python kafka_setup/create_topics.py
```

### 3. Run All Services

```bash
# Option A: Use the launcher script
./run.sh start

# Option B: Start individually
python spark_streaming/stream_processor.py &   # Wait ~60s for init
python mitigation/mitigation_consumer.py &
python monitoring/dashboard.py &
```

To run Spark in distributed mode against your Docker Spark master:

```bash
SPARK_MASTER_MODE=cluster \
SPARK_MASTER_URL=spark://spark-master:7077 \
KAFKA_BOOTSTRAP_SERVERS=kafka:29092 \
python spark_streaming/stream_processor.py
```

Default (`SPARK_MASTER_MODE=auto`) runs local mode for `localhost:9092` and cluster mode for `kafka:29092`.

### 4. Generate Attack Traffic

```bash
python producers/synthetic_event_generator.py \
    --eps 20 --attack-ratio 0.6 --duration 60
```

### 5. View Dashboard

Open **http://localhost:5000** in your browser.

### 6. Run Analytics

```bash
python analytics/analyze_results.py
```

### 6a. Run Supervised ML Benchmark (Optional)

Train and evaluate a supervised baseline model on a labeled CSV dataset:

```bash
python analytics/ml_benchmark.py \
  --dataset data/datasets/your_dataset.csv \
  --label-col label
```

Artifacts are written to `analytics/output/ml_benchmark/`.

The promoted model is copied into the registry and can be used by the live Spark streaming path when `SUPERVISED_DETECTION_ENABLED=true`.

### 6b. Drift Monitoring Workflow (Optional)

Build a baseline distribution from streaming events:

```bash
python analytics/drift_monitor.py build-baseline --timeout-ms 15000
```

Check drift against the baseline:

```bash
python analytics/drift_monitor.py check-drift --timeout-ms 15000 --threshold 0.2
```

To trigger retraining when drift is detected, supply a labeled dataset:

```bash
python analytics/drift_monitor.py check-drift \
  --timeout-ms 15000 \
  --threshold 0.2 \
  --retrain-dataset data/datasets/your_dataset.csv \
  --label-col label
```

### 7. Stop

```bash
./run.sh stop
docker compose down
```

## Testing

### Unit Tests (no infrastructure required)

Run the pytest unit tests — these cover formatter/parser/playbooks/enforcement and mitigation commit reliability behavior:

```bash
python -m pytest tests/ -v
```

**Expected output:** all tests passed (count may vary as new tests are added)

### Integration Test (requires Docker + Kafka)

Run the automated end-to-end test that starts all components, generates traffic, and verifies detection + mitigation:

```bash
./run.sh test
# or directly:
python tests/integration_test.py
```

**Expected output:**
```
CHECKS PASSED: 7/7
✓ ALL CHECKS PASSED — End-to-end pipeline verified!
```

## Key Design Decisions

1. **Sliding windows** — Each detector uses overlapping time windows (e.g., 60s window, 10s slide) for near-real-time detection without missing boundary events.
2. **Watermarking** — 30-second watermark allows late-arriving events while bounding state size.
3. **Deduplication + manual offset commits** — Mitigation consumer deduplicates actions within a 60s window and commits Kafka offsets only after successful handling.
4. **Separation of concerns** — Detection (Spark) and mitigation (Python consumer) are decoupled via Kafka topics, enabling independent scaling.
5. **Simulated enforcement** — Blocklist/rate-limit stored as JSON files (production would call firewall APIs).
6. **Model registry promotion** — The latest supervised benchmark model is promoted for optional live inference.

## Event Schema

Each security event follows a canonical 13-field JSON schema:

```json
{
  "event_id": "uuid-v4",
  "timestamp": "ISO-8601",
  "event_type": "login_failure | connection_attempt | page_access | ...",
  "src_ip": "192.168.1.100",
  "dst_port": 443,
  "username": "admin",
  "http_method": "POST",
  "endpoint": "/api/login",
  "status_code": 401,
  "user_agent": "Mozilla/5.0 ...",
  "bytes_sent": 1024,
  "protocol": "TCP",
  "label": "brute_force | dos | port_scan | web_scan | privilege_escalation | normal"
}
```

## Kafka Topics

| Topic               | Partitions | Purpose                              |
|----------------------|------------|--------------------------------------|
| `security_events`   | 3          | Raw ingested security events         |
| `alerts`            | 2          | Detection alerts from Spark          |
| `mitigation_actions`| 2          | Mitigation commands from Spark       |
| `audit_log`         | 1          | Enforcement audit trail              |

## Known Limitations

- **Simulated enforcement** — Blocklist and rate limits are stored as local JSON files. A production system would integrate with firewall APIs (iptables, WAF, cloud security groups).
- **Single-node Spark** — Runs in `local[*]` mode. For production, deploy on a Spark cluster (YARN, Kubernetes, or Standalone).
- **Live supervised inference is optional** — `spark_streaming/supervised_detection.py` can score batches when a promoted model exists, but it depends on schema compatibility with the trained artifact.
- **Drift-triggered retraining is dataset-driven** — `analytics/drift_monitor.py` can launch retraining when a labeled dataset path is supplied, but automated dataset collection is not implemented.
- **No authentication** — The Flask dashboard and Kafka brokers have no auth/TLS configured.
- **Spark containers unused** — The `docker-compose.yml` includes Spark master/worker containers but streaming runs locally via PySpark for faster development iteration.

## Enforcement Modes

Mitigation supports pluggable enforcement adapters:

- `ENFORCEMENT_MODE=file` (default): safe simulation mode using JSON state files.
- `ENFORCEMENT_MODE=iptables`: optional host firewall command execution.
- `ENFORCEMENT_DRY_RUN=true` (default): prints intended firewall commands without applying system changes.
- `SOAR_WEBHOOK_ENABLED=true` + `SOAR_WEBHOOK_URL=...`: optional POST callback for external SIEM/SOAR systems.

Example (real command mode; use with caution):

```bash
ENFORCEMENT_MODE=iptables ENFORCEMENT_DRY_RUN=false \
python mitigation/mitigation_consumer.py
```

SOAR/SIEM webhook mode example:

```bash
SOAR_WEBHOOK_ENABLED=true \
SOAR_WEBHOOK_URL="https://soar.example/api/incidents" \
SOAR_WEBHOOK_TOKEN="<token>" \
python mitigation/mitigation_consumer.py
```

---

**Course:** Big Data Analytics  
**System:** Autonomous Cyber-Defense System — Real-Time Intrusion Detection and Auto-Mitigation
