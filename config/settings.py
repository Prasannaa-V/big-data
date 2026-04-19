"""
Central configuration for the Autonomous Cyber-Defense System.
"""

import os

# --- Kafka Configuration ---
KAFKA_BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "127.0.0.1:9092")
KAFKA_BOOTSTRAP_SERVERS_DOCKER = "kafka:29092"

KAFKA_TOPICS = {
    "security_events": {
        "name": "security_events",
        "partitions": 3,
        "replication_factor": 1,
    },
    "alerts": {
        "name": "alerts",
        "partitions": 2,
        "replication_factor": 1,
    },
    "mitigation_actions": {
        "name": "mitigation_actions",
        "partitions": 2,
        "replication_factor": 1,
    },
    "audit_log": {
        "name": "audit_log",
        "partitions": 1,
        "replication_factor": 1,
    },
    "hitl_review": {
        "name": "hitl_review",
        "partitions": 1,
        "replication_factor": 1,
    },
    "supervised_predictions": {
        "name": "supervised_predictions",
        "partitions": 2,
        "replication_factor": 1,
    },
}

# --- Detection Thresholds ---
DETECTION_RULES = {
    "brute_force": {
        "failed_login_threshold": 5,
        "window_seconds": 60,
        "severity": "HIGH",
    },
    "port_scan": {
        "unique_ports_threshold": 10,
        "window_seconds": 30,
        "severity": "MEDIUM",
    },
    "dos_attack": {
        "request_rate_threshold": 100,
        "window_seconds": 10,
        "severity": "CRITICAL",
    },
    "web_scan": {
        "error_404_threshold": 20,
        "window_seconds": 60,
        "severity": "MEDIUM",
    },
    "privilege_escalation": {
        "admin_access_threshold": 3,
        "window_seconds": 120,
        "severity": "CRITICAL",
    },
}

# --- Spark Configuration ---
SPARK_APP_NAME = "CyberDefenseStreamProcessor"
SPARK_CHECKPOINT_DIR = "/opt/spark-app/data/checkpoints"
SPARK_MASTER_MODE = os.environ.get("SPARK_MASTER_MODE", "auto")  # auto | local | cluster
SPARK_MASTER_URL = os.environ.get("SPARK_MASTER_URL", "spark://spark-master:7077")
SPARK_WATERMARK_SECONDS = 30
SPARK_WINDOW_DURATION = "60 seconds"
SPARK_SLIDE_DURATION = "10 seconds"

# --- Adaptive Detection Configuration ---
ADAPTIVE_DETECTION = {
    "enabled": True,
    "min_samples_per_window": 5,
    "baseline_multiplier": 1.5,
    "fallback_static_floor": {
        "brute_force": 5,
        "dos": 100,
        "port_scan": 10,
        "web_scan": 20,
        "privilege_escalation": 3,
    },
}

# --- Unsupervised Anomaly Detection Configuration ---
ANOMALY_DETECTION = {
    "enabled": True,
    "zscore_threshold_high": 2.5,
    "zscore_threshold_critical": 4.0,
    "min_stddev": 1.0,
}

# --- Confidence Scoring Configuration ---
CONFIDENCE_SCORING = {
    "auto_mitigate_threshold": 70,     # >=70 → auto-block
    "hitl_review_threshold": 66,       # 66-69 → hold for human review
    # Below 66 → log only
    "weights": {
        "rule_match": 0.35,            # Weight for rule-based detection match
        "anomaly_score": 0.20,         # Weight for anomaly z-score magnitude
        "severity": 0.25,              # Weight for severity level
        "recurrence": 0.05,            # Weight for IP recurrence history (low: workers are isolated)
        "threshold_overshoot": 0.15,   # Weight for how far metric exceeds threshold
    },
    "severity_multipliers": {
        "CRITICAL": 1.0,
        "HIGH": 0.8,
        "MEDIUM": 0.5,
        "LOW": 0.2,
    },
}

# --- Human-in-the-Loop (HITL) Configuration ---
HITL_CONFIG = {
    "enabled": True,
    "review_timeout_minutes": 3,       # Auto-escalate after 3 min with no decision
    "auto_escalate_on_timeout": True,   # Promote to auto-mitigate if no human responds
}

# --- ML-Based Detection Configuration (Isolation Forest) ---
ML_DETECTION = {
    "enabled": True,
    "contamination": 0.05,             # Expected anomaly fraction
    "n_estimators": 100,               # Number of trees in Isolation Forest
    "features": [
        "request_count", "avg_bytes", "server_error_count",
    ],
    "retrain_interval_batches": 50,    # Retrain model every N micro-batches
    "min_training_samples": 100,       # Minimum samples before model can predict
    "score_threshold": -0.3,           # Isolation Forest decision threshold
}

# --- Mitigation Configuration ---
MITIGATION_ACTIONS = {
    "HIGH": "block_ip",
    "CRITICAL": "block_ip_and_rate_limit",
    "MEDIUM": "rate_limit",
    "LOW": "log_only",
}

BLOCKLIST_FILE = "data/blocklist.json"
RATE_LIMITS_FILE = "data/rate_limits.json"
AUDIT_LOG_FILE = "data/audit_log.jsonl"

# --- Enforcement Adapter Configuration ---
ENFORCEMENT_MODE = os.environ.get("ENFORCEMENT_MODE", "file")  # file | iptables
ENFORCEMENT_DRY_RUN = os.environ.get("ENFORCEMENT_DRY_RUN", "true").lower() == "true"
ENFORCEMENT_CHAIN = os.environ.get("ENFORCEMENT_CHAIN", "INPUT")

# --- Sensitive Endpoints (for privilege-escalation detection) ---
SENSITIVE_ENDPOINTS = ["/admin", "/api/config", "/admin/users", "/db/export"]

# --- SOAR ---
SOAR_WEBHOOK_ENABLED = False
SOAR_WEBHOOK_URL = ""
SOAR_WEBHOOK_TOKEN = ""
SOAR_WEBHOOK_TIMEOUT_SECONDS = 5.0
