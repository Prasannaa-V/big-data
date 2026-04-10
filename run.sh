#!/usr/bin/env bash
# ============================================================
#  Autonomous Cyber-Defense System — Launcher
# ============================================================
#  Usage:
#    ./run.sh start     Start all services
#    ./run.sh stop      Stop all services
#    ./run.sh status    Show running services
#    ./run.sh test      Run integration test
# ============================================================

set -euo pipefail
cd "$(dirname "$0")"

VENV=".venv/bin/python"
LOG_DIR="/tmp/cyberdefense"
mkdir -p "$LOG_DIR"

# Optional toggle for supervised model scoring in stream processor.
# Enable with: SUPERVISED_DETECTION_ENABLED=true ./run.sh start
SUPERVISED_DETECTION_ENABLED="${SUPERVISED_DETECTION_ENABLED:-false}"
SUPERVISED_MODEL_PATH="${SUPERVISED_MODEL_PATH:-}"

PID_DIR="/tmp/cyberdefense/pids"
mkdir -p "$PID_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

banner() {
    echo -e "${CYAN}"
    echo "============================================================"
    echo "  AUTONOMOUS CYBER-DEFENSE SYSTEM"
    echo "============================================================"
    echo -e "${NC}"
}

is_running() {
    local name=$1
    local pidfile="$PID_DIR/${name}.pid"
    if [[ -f "$pidfile" ]]; then
        local pid
        pid=$(cat "$pidfile")
        if kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

start_service() {
    local name=$1 script=$2 label=$3
    if is_running "$name"; then
        echo -e "  ${YELLOW}[SKIP]${NC} $label already running (PID $(cat "$PID_DIR/${name}.pid"))"
        return
    fi
    nohup $VENV "$script" > "$LOG_DIR/${name}.log" 2>&1 &
    local pid=$!
    echo "$pid" > "$PID_DIR/${name}.pid"
    echo -e "  ${GREEN}[OK]${NC}   $label started (PID $pid) → $LOG_DIR/${name}.log"
}

stop_service() {
    local name=$1 label=$2
    local pidfile="$PID_DIR/${name}.pid"
    if [[ -f "$pidfile" ]]; then
        local pid
        pid=$(cat "$pidfile")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 1
            kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
            echo -e "  ${GREEN}[OK]${NC}   $label stopped (PID $pid)"
        else
            echo -e "  ${YELLOW}[SKIP]${NC} $label not running"
        fi
        rm -f "$pidfile"
    else
        echo -e "  ${YELLOW}[SKIP]${NC} $label — no PID file"
    fi
}

wait_for_kafka() {
    echo -e "  ${YELLOW}[INFO]${NC} Waiting for Kafka to be ready..."
    local max_attempts=30
    for i in $(seq 1 $max_attempts); do
        if docker exec kafka kafka-broker-api-versions --bootstrap-server localhost:9092 > /dev/null 2>&1; then
            echo -e "  ${GREEN}[OK]${NC}   Kafka is ready"
            return 0
        fi
        sleep 2
    done
    echo -e "  ${RED}[FAIL]${NC} Kafka not ready after ${max_attempts} attempts"
    return 1
}

cmd_start() {
    banner
    echo -e "${CYAN}Starting services...${NC}\n"

    # 1. Check Docker containers
    if ! docker ps --format '{{.Names}}' | grep -q kafka; then
        echo -e "  ${YELLOW}[INFO]${NC} Starting Docker containers..."
        docker compose up -d --build
        echo -e "  ${GREEN}[OK]${NC}   Docker containers started"
    else
        echo -e "  ${GREEN}[OK]${NC}   Docker containers already running"
    fi

    # 1.5. Wait for Kafka to be healthy
    wait_for_kafka

    # 1.6. Setup topics
    echo -e "  ${YELLOW}[INFO]${NC} Creating Kafka topics if missing..."
    $VENV kafka_setup/create_topics.py

    # 2. Start Spark stream processor on the Docker cluster via spark-submit
    if docker exec spark-master ps aux 2>/dev/null | grep -q "stream_processor"; then
        echo -e "  ${YELLOW}[SKIP]${NC} Spark Stream Processor already running on cluster"
    else
        echo -e "  ${YELLOW}[INFO]${NC} Clearing old checkpoints and setting permissions..."
        # Remove root-owned files from inside the container if it's running
        if docker ps | grep -q "spark-master"; then
            docker exec --user root spark-master rm -rf /opt/spark-app/data/checkpoints 2>/dev/null || true
            docker exec --user root spark-master sh -c 'rm -f /opt/spark-app/data/*.json /opt/spark-app/data/*.jsonl 2>/dev/null' || true
        fi
        rm -rf "$PWD/data/checkpoints" 2>/dev/null || true
        mkdir -p "$PWD/data/checkpoints"
        chmod -R 777 "$PWD/data/checkpoints" 2>/dev/null || true
        echo -e "  ${YELLOW}[INFO]${NC} Clearing persistent data for clean start..."
        rm -f "$PWD"/data/*.json 2>/dev/null || true
        rm -f "$PWD"/data/*.jsonl 2>/dev/null || true

        # Run docker exec --user root so Ivy cache natively resolves to /root/.ivy2 which is writable!
        nohup docker exec --user root \
            -e SUPERVISED_DETECTION_ENABLED="$SUPERVISED_DETECTION_ENABLED" \
            -e SUPERVISED_MODEL_PATH="$SUPERVISED_MODEL_PATH" \
            spark-master \
            /opt/spark/bin/spark-submit \
            --master spark://spark-master:7077 \
            --deploy-mode client \
            --name CyberDefenseStreamProcessor \
            --packages "org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.8" \
            --conf "spark.sql.shuffle.partitions=4" \
            --conf "spark.streaming.stopGracefullyOnShutdown=true" \
            --conf "spark.executor.memory=1g" \
            --conf "spark.driver.memory=512m" \
            --conf "spark.sql.adaptive.enabled=false" \
            --conf "spark.pyspark.python=/usr/bin/python3" \
            --conf "spark.pyspark.driver.python=/usr/bin/python3" \
            --conf "spark.executorEnv.PYTHONPATH=/opt/spark-app" \
            --conf "spark.executorEnv.KAFKA_BOOTSTRAP_SERVERS=kafka:29092" \
            /opt/spark-app/spark_streaming/stream_processor.py \
            > "$LOG_DIR/spark.log" 2>&1 &

        local spark_pid=$!
        echo "$spark_pid" > "$PID_DIR/spark.pid"
        echo -e "  ${GREEN}[OK]${NC}   Spark job submitted to cluster (PID $spark_pid) → $LOG_DIR/spark.log"
        echo -e "  ${CYAN}[INFO]${NC} Spark Master UI: http://localhost:8080"
        echo -e "  ${CYAN}[INFO]${NC} Spark App UI:    http://localhost:4040"
        echo "  Waiting 30s for Spark initialization..."
        sleep 30
    fi

    # 3. Start Mitigation consumer (runs on host, connects to Kafka via 127.0.0.1)
    start_service "mitigation" "mitigation/mitigation_consumer.py" "Mitigation Consumer"

    # 4. Start Dashboard (runs on host)
    start_service "dashboard" "monitoring/dashboard.py" "Monitoring Dashboard"
    sleep 2

    echo ""
    echo -e "${GREEN}All services started!${NC}"
    echo -e "  Dashboard:    ${CYAN}http://localhost:5000${NC}"
    echo -e "  Spark Master: ${CYAN}http://localhost:8080${NC}"
    echo -e "  Spark App UI: ${CYAN}http://localhost:4040${NC}"
    echo ""
    echo "To generate events:"
    echo "  $VENV producers/synthetic_event_generator.py --eps 20 --attack-ratio 0.6 --duration 60"
}

cmd_stop() {
    banner
    echo -e "${CYAN}Stopping services...${NC}\n"

    stop_service "dashboard" "Monitoring Dashboard"
    stop_service "mitigation" "Mitigation Consumer"
    stop_service "spark" "Spark Stream Processor"

    # Stop Spark stream processor running inside the spark-master container.
    if docker ps --format '{{.Names}}' | grep -q '^spark-master$'; then
        docker exec spark-master pkill -f "stream_processor.py" 2>/dev/null || true
    fi

    # Also kill any stray processes
    pkill -f "stream_processor.py" 2>/dev/null || true
    pkill -f "mitigation_consumer.py" 2>/dev/null || true
    pkill -f "dashboard.py" 2>/dev/null || true

    echo ""
    echo -e "${GREEN}All services stopped.${NC}"
    echo "  (Docker containers still running — use 'docker compose down' to stop)"
}

cmd_status() {
    banner
    echo -e "${CYAN}Service Status:${NC}\n"

    for name_label in "spark:Spark Stream Processor" "mitigation:Mitigation Consumer" "dashboard:Monitoring Dashboard"; do
        name="${name_label%%:*}"
        label="${name_label#*:}"
        if is_running "$name"; then
            pid=$(cat "$PID_DIR/${name}.pid")
            echo -e "  ${GREEN}[RUNNING]${NC}  $label (PID $pid)"
        else
            echo -e "  ${RED}[STOPPED]${NC}  $label"
        fi
    done

    echo ""
    echo -e "${CYAN}Docker containers:${NC}"
    docker ps --format '  {{.Names}}\t{{.Status}}' --filter "name=kafka" --filter "name=zookeeper" --filter "name=spark" 2>/dev/null || echo "  Docker not available"

    echo ""
    echo -e "${CYAN}Spark Cluster:${NC}"
    echo "  Master UI:  http://localhost:8080"
    echo "  Worker UI:  http://localhost:8081"
    echo "  App UI:     http://localhost:4040"
}

cmd_test() {
    banner
    echo -e "${CYAN}Running integration test...${NC}\n"
    $VENV tests/integration_test.py
}

# Main dispatch
case "${1:-}" in
    start)  cmd_start ;;
    stop)   cmd_stop ;;
    status) cmd_status ;;
    test)   cmd_test ;;
    *)
        echo "Usage: $0 {start|stop|status|test}"
        exit 1
        ;;
esac
