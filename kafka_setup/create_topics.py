"""
Kafka Topic Creator
====================
Creates required Kafka topics from the central configuration.

Usage:
  cd "/home/prasannaa/Projects/big data"
  .venv/bin/python kafka_setup/create_topics.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kafka.admin import KafkaAdminClient, NewTopic
from kafka.errors import TopicAlreadyExistsError

from config.settings import KAFKA_BOOTSTRAP_SERVERS, KAFKA_TOPICS

KAFKA_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", KAFKA_BOOTSTRAP_SERVERS)


def create_topics():
    """Create all configured Kafka topics."""
    print(f"Connecting to Kafka at {KAFKA_SERVERS}...")

    # Retry connection
    admin = None
    for attempt in range(5):
        try:
            admin = KafkaAdminClient(bootstrap_servers=KAFKA_SERVERS)
            break
        except Exception as exc:
            if attempt < 4:
                print(f"  Attempt {attempt + 1} failed, retrying in 5s...")
                time.sleep(5)
            else:
                print(f"  Could not connect to Kafka: {exc}")
                sys.exit(1)

    existing = set(admin.list_topics())
    topics_to_create = []

    for topic_key, topic_config in KAFKA_TOPICS.items():
        name = topic_config["name"]
        if name in existing:
            print(f"  [SKIP] Topic '{name}' already exists")
            continue
        topics_to_create.append(
            NewTopic(
                name=name,
                num_partitions=topic_config["partitions"],
                replication_factor=topic_config["replication_factor"],
            )
        )
        print(f"  [NEW]  Topic '{name}' (partitions={topic_config['partitions']})")

    if topics_to_create:
        try:
            admin.create_topics(new_topics=topics_to_create, validate_only=False)
            print(f"\n  Created {len(topics_to_create)} topic(s) successfully.")
        except TopicAlreadyExistsError:
            print("  Some topics already existed (race condition).")
    else:
        print("\n  All topics already exist.")

    admin.close()


if __name__ == "__main__":
    create_topics()
