FROM apache/spark:3.5.8-python3

USER root

# Install Python dependencies needed by the streaming application
RUN pip install --no-cache-dir \
    kafka-python==2.0.2 \
    scikit-learn>=1.6.0 \
    numpy>=1.26.0 \
    pandas>=2.2.0

# Create writable Ivy cache directory for the spark user
# (default home is /nonexistent which doesn't exist)
RUN mkdir -p /tmp/.ivy2 && chmod 777 /tmp/.ivy2

# Set HOME so Ivy writes to /tmp instead of /nonexistent
ENV HOME=/tmp

# Pre-download the Kafka connector JAR so spark-submit doesn't need to resolve at runtime
RUN /opt/spark/bin/spark-submit \
    --packages "org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.8" \
    --class org.apache.spark.deploy.DummyDoesNotExist \
    /dev/null 2>/dev/null || true

# The project will be mounted at /opt/spark-app
WORKDIR /opt/spark-app

USER spark
