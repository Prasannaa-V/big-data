#!/usr/bin/env python3
"""
Supervised ML Benchmark for IDS Datasets
========================================

Trains and evaluates baseline supervised models on a labeled CSV dataset,
then writes metrics and model artifacts for literature-gap closure.

Usage:
  .venv/bin/python analytics/ml_benchmark.py \
      --dataset data/datasets/unsw_nb15_sample.csv \
      --label-col label
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

# Allow direct execution via `python analytics/ml_benchmark.py` from the repo root.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analytics.model_registry import register_model


OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output", "ml_benchmark")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def load_dataset(path: str, label_col: str) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.read_csv(path)
    if label_col not in df.columns:
        raise ValueError(f"Label column '{label_col}' not found in dataset")

    y = df[label_col].astype(str)
    x = df.drop(columns=[label_col])

    if x.empty:
        raise ValueError("Dataset has no feature columns after dropping label")

    return x, y


def build_pipeline(x: pd.DataFrame) -> Pipeline:
    numeric_cols = x.select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical_cols = [c for c in x.columns if c not in numeric_cols]

    numeric_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore")),
        ]
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", numeric_transformer, numeric_cols),
            ("cat", categorical_transformer, categorical_cols),
        ]
    )

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight="balanced_subsample",
        n_jobs=-1,
    )

    return Pipeline(steps=[("preprocess", preprocessor), ("model", model)])


def evaluate_model(pipeline: Pipeline, x_test: pd.DataFrame, y_test: pd.Series) -> dict:
    y_pred = pipeline.predict(x_test)

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test,
        y_pred,
        average="weighted",
        zero_division=0,
    )

    metrics = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision_weighted": float(precision),
        "recall_weighted": float(recall),
        "f1_weighted": float(f1),
        "labels": sorted([str(v) for v in y_test.unique()]),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "classification_report": classification_report(y_test, y_pred, zero_division=0, output_dict=True),
    }
    return metrics


def main():
    parser = argparse.ArgumentParser(description="Supervised ML benchmark for intrusion detection datasets")
    parser.add_argument("--dataset", required=True, help="Path to labeled CSV dataset")
    parser.add_argument("--label-col", default="label", help="Label column name (default: label)")
    parser.add_argument("--test-size", type=float, default=0.2, help="Test split ratio (default: 0.2)")
    parser.add_argument("--random-state", type=int, default=42, help="Random seed")
    args = parser.parse_args()

    print("=" * 65)
    print("  SUPERVISED IDS BENCHMARK")
    print("=" * 65)
    print(f"  Dataset      : {args.dataset}")
    print(f"  Label column : {args.label_col}")

    x, y = load_dataset(args.dataset, args.label_col)
    print(f"  Rows         : {len(x)}")
    print(f"  Features     : {x.shape[1]}")
    print(f"  Classes      : {y.nunique()}")

    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=args.test_size,
        random_state=args.random_state,
        stratify=y if y.nunique() > 1 else None,
    )

    pipeline = build_pipeline(x)
    pipeline.fit(x_train, y_train)

    metrics = evaluate_model(pipeline, x_test, y_test)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    model_path = os.path.join(OUTPUT_DIR, f"rf_model_{ts}.joblib")
    metrics_path = os.path.join(OUTPUT_DIR, f"metrics_{ts}.json")

    joblib.dump(pipeline, model_path)

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": os.path.abspath(args.dataset),
        "label_col": args.label_col,
        "rows": int(len(x)),
        "features": int(x.shape[1]),
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "model": "RandomForestClassifier",
        "metrics": metrics,
        "artifacts": {
            "model_path": model_path,
            "metrics_path": metrics_path,
        },
    }

    with open(metrics_path, "w") as f:
        json.dump(payload, f, indent=2)

    register_model(model_path, {
        "dataset": os.path.abspath(args.dataset),
        "label_col": args.label_col,
        "model": "RandomForestClassifier",
        "metrics_path": metrics_path,
    })

    print("\nBenchmark complete")
    print(f"  Accuracy     : {metrics['accuracy']:.4f}")
    print(f"  Precision(w) : {metrics['precision_weighted']:.4f}")
    print(f"  Recall(w)    : {metrics['recall_weighted']:.4f}")
    print(f"  F1(w)        : {metrics['f1_weighted']:.4f}")
    print(f"  Model saved  : {model_path}")
    print(f"  Metrics saved: {metrics_path}")


if __name__ == "__main__":
    main()
