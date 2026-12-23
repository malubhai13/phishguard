"""
train_model.py — Reproducible training pipeline for PhishGuard's 25-feature Random Forest model.

Usage:
    python train_model.py --dataset dataset.csv
    python train_model.py --dataset raw_urls.csv --export-json

Note:
    This script preserves the exact 25-feature contract defined in app/features.py.
    It will NOT silently generate synthetic Gaussian noise over real model artifacts
    unless --allow-synthetic is explicitly supplied.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from app.features import FEATURE_NAMES, extract

warnings.filterwarnings("ignore")


def _generate_synthetic_dataset(n_samples: int = 5000, output_path: Path = Path("dataset.csv")) -> pd.DataFrame:
    """Explicitly opt-in synthetic dataset for pipeline smoke-testing only."""
    print("[WARNING] Generating synthetic Gaussian dataset for pipeline testing only.")
    print("[WARNING] Models trained on synthetic data are NOT suitable for real phishing detection.")
    rng = np.random.default_rng(42)

    half = n_samples // 2
    x_legit = np.abs(rng.normal(loc=0.3, scale=0.1, size=(half, len(FEATURE_NAMES))))
    x_phish = np.abs(rng.normal(loc=0.7, scale=0.2, size=(n_samples - half, len(FEATURE_NAMES))))

    x = np.vstack([x_legit, x_phish])
    y = np.array([0] * half + [1] * (n_samples - half))

    df = pd.DataFrame(x, columns=FEATURE_NAMES)
    df["label"] = y
    df.to_csv(output_path, index=False)
    return df


def _load_dataset(dataset_path: Path, allow_synthetic: bool) -> pd.DataFrame:
    if not dataset_path.exists():
        if not allow_synthetic:
            raise FileNotFoundError(
                f"Dataset not found at '{dataset_path}'. Provide a real labeled CSV "
                "(with 'url' and 'label' columns, or all 25 FEATURE_NAMES + 'label'), "
                "or pass --allow-synthetic strictly for smoke-testing."
            )
        return _generate_synthetic_dataset(output_path=dataset_path)

    print(f"Loading dataset from {dataset_path}...")
    df = pd.read_csv(dataset_path)

    if "label" not in df.columns:
        raise ValueError("Dataset must contain a 'label' column (0 = legitimate, 1 = phishing).")

    missing_features = [f for f in FEATURE_NAMES if f not in df.columns]
    if missing_features:
        if "url" not in df.columns:
            raise ValueError(
                f"Dataset is missing required feature columns ({missing_features[:5]}...) "
                "and has no 'url' column to extract them from."
            )
        print(f"Extracting {len(FEATURE_NAMES)} features from {len(df)} raw URLs...")
        extracted = [extract(u) for u in df["url"].astype(str).values]
        feat_df = pd.DataFrame(extracted, columns=FEATURE_NAMES)
        feat_df["label"] = df["label"].values
        df = feat_df

    df = df[FEATURE_NAMES + ["label"]].dropna()
    return df


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PhishGuard 25-feature Random Forest model")
    parser.add_argument("--dataset", type=str, default="dataset.csv", help="Path to labeled CSV dataset")
    parser.add_argument("--output", type=str, default="model/phishing_model.pkl", help="Output joblib path")
    parser.add_argument("--n-estimators", type=int, default=200, help="Number of trees")
    parser.add_argument("--max-depth", type=int, default=None, help="Maximum tree depth (optional)")
    parser.add_argument("--allow-synthetic", action="store_true", help="Allow generating synthetic data if missing")
    parser.add_argument("--export-json", action="store_true", help="Also export model/model.json for serverless runtimes")
    args = parser.parse_args()

    print("=" * 60)
    print(" PhishGuard — 25-Feature Random Forest Training Pipeline")
    print("=" * 60)

    df = _load_dataset(Path(args.dataset), allow_synthetic=args.allow_synthetic)
    X = df[FEATURE_NAMES].to_numpy(dtype=float)
    y = df["label"].to_numpy(dtype=int)

    print(f"Dataset shape: {X.shape[0]} samples, {X.shape[1]} features")
    unique, counts = np.unique(y, return_counts=True)
    print(f"Class distribution: {dict(zip(unique.tolist(), counts.tolist()))}")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y if len(unique) > 1 else None
    )

    print(f"Training RandomForestClassifier(n_estimators={args.n_estimators}, max_depth={args.max_depth})...")
    t0 = time.time()
    model = RandomForestClassifier(
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    print(f"Training completed in {time.time() - t0:.2f}s")

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n--- Evaluation Metrics (Held-out 20% Test Split) ---")
    print(f"Accuracy : {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"Recall   : {recall_score(y_test, y_pred, zero_division=0):.4f}")
    print(f"F1-Score : {f1_score(y_test, y_pred, zero_division=0):.4f}")
    if len(np.unique(y_test)) > 1:
        print(f"ROC-AUC  : {roc_auc_score(y_test, y_prob):.4f}")

    cm = confusion_matrix(y_test, y_pred)
    if cm.shape == (2, 2):
        print(f"\nConfusion Matrix:\n  TN={cm[0][0]:<5} FP={cm[0][1]:<5}\n  FN={cm[1][0]:<5} TP={cm[1][1]:<5}")

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"], zero_division=0))

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_path)
    print(f"Saved model artifact to: {output_path}")

    if args.export_json:
        from model.export_model_json import export_rf_to_json

        export_rf_to_json(model, output_path.parent / "model.json")


if __name__ == "__main__":
    main()
