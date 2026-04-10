import os
from pyspark.sql import SparkSession

def main():
    print("============================================================")
    print("  COLD STORAGE DATA LAKE VIEWER")
    print("============================================================")
    
    lake_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "data_lake", "raw_events"))
    
    if not os.path.exists(lake_path):
        print(f"Error: Data lake directory not found at {lake_path}")
        print("Please ensure your Spark stream processor has started and received events.")
        return

    print("[INFO] Starting Spark Session to read Parquet files...\n")
    spark = SparkSession.builder \
        .appName("DataLakeViewer") \
        .master("local[*]") \
        .getOrCreate()
        
    spark.sparkContext.setLogLevel("ERROR")

    try:
        # Read the compressed Parquet data
        df = spark.read.parquet(lake_path)
        
        total_rows = df.count()
        print(f"\n[SUCCESS] Successfully loaded {total_rows} events from the Data Lake.\n")
        
        print("--- LATEST 15 STORED EVENTS ---")
        # Show the most recent 15 events in a neat table format
        df.orderBy(df["timestamp"].desc()).select("timestamp", "src_ip", "event_type", "endpoint", "status_code", "label").show(15, truncate=False)
        
        print("\n--- SCHEMA OF COMPRESSED PARQUET FILES ---")
        df.printSchema()
        
    except Exception as e:
        print(f"\n[ERROR] Could not read data lake: {e}")
    finally:
        spark.stop()

if __name__ == "__main__":
    main()
