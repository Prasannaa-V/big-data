"""
Quick PySpark + Kafka connectivity test.

This is a manual smoke test — not part of the automated pytest suite.
Run directly:  .venv/bin/python tests/test_spark_kafka.py
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Guard: only run when executed directly (not when pytest collects)
if __name__ == "__main__":
    from pyspark.sql import SparkSession
    from pyspark.sql import functions as F

    KAFKA_PKG = "org.apache.spark:spark-sql-kafka-0-10_2.13:4.1.1"

    print("[TEST] Creating SparkSession...")
    spark = (
        SparkSession.builder
        .appName("CyberDefenseTest")
        .master("local[2]")
        .config("spark.jars.packages", KAFKA_PKG)
        .config("spark.sql.shuffle.partitions", "2")
        .getOrCreate()
    )
    print(f"[TEST] Spark version: {spark.version}")

    # Quick batch read from Kafka to verify connectivity
    print("[TEST] Reading from Kafka security_events topic (batch mode)...")
    df = (
        spark.read
        .format("kafka")
        .option("kafka.bootstrap.servers", "localhost:9092")
        .option("subscribe", "security_events")
        .option("startingOffsets", "earliest")
        .option("endingOffsets", "latest")
        .load()
    )

    count = df.count()
    print(f"[TEST] Total messages in security_events: {count}")

    if count > 0:
        from pyspark.sql.types import StructType, StructField, StringType
        schema = StructType([
            StructField("event_id", StringType()),
            StructField("timestamp", StringType()),
            StructField("event_type", StringType()),
            StructField("src_ip", StringType()),
            StructField("label", StringType()),
        ])
        sample = (
            df.select(F.from_json(F.col("value").cast("string"), schema).alias("d"))
            .select("d.*")
            .limit(3)
        )
        sample.show(truncate=False)

    spark.stop()
    print("[TEST] PYSPARK_KAFKA_OK")
