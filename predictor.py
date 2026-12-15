#!/usr/bin/env python3
"""
predictor.py – loads model & scaler from resource/ and exposes predict_with_metrics(feature_dict)
Auto-detects model input/hidden dims from checkpoint keys.
"""

import os
import json
import torch
import torch.nn as nn
import numpy as np
from joblib import load
from sklearn.metrics import precision_score, recall_score, f1_score, accuracy_score
from collections import deque
import pandas as pd
import time

# === NEW ===
FEATURE_SAVE_DIR = os.path.join(os.path.dirname(__file__), "features")
os.makedirs(FEATURE_SAVE_DIR, exist_ok=True)
# ============

RESOURCE_DIR = os.path.join(os.path.dirname(__file__), "resource")
MODEL_PATH = os.path.join(RESOURCE_DIR, "model.pth")
SCALER_PATH = os.path.join(RESOURCE_DIR, "scaler.joblib")
FEATURE_PATH = os.path.join(RESOURCE_DIR, "feature_names.json")
LABEL_MAP_PATH = os.path.join(RESOURCE_DIR, "label_map.json")
MODEL_META_PATH = os.path.join(RESOURCE_DIR, "model_meta.json")

with open(FEATURE_PATH, "r") as f:
    FEATURE_COLUMNS = json.load(f)
with open(LABEL_MAP_PATH, "r") as f:
    LABEL_MAP = json.load(f)
IDX_TO_LABEL = {int(k): v for k, v in LABEL_MAP.items()}

FEATURES_PER_STEP = len(FEATURE_COLUMNS) // 16 if len(FEATURE_COLUMNS) % 16 == 0 else len(FEATURE_COLUMNS) // 8
TIME_STEPS = len(FEATURE_COLUMNS) // FEATURES_PER_STEP

scaler = load(SCALER_PATH)
device = torch.device("cpu")

state_dict = torch.load(MODEL_PATH, map_location=device)
first_key = [k for k in state_dict.keys() if "lstm_layers.0.weight_ih_l0" in k]
if not first_key:
    first_key = [k for k in state_dict.keys() if "weight_ih_l0" in k]
if not first_key:
    raise RuntimeError("Could not find LSTM weight key in checkpoint.")
first_key = first_key[0]
HIDDEN_SIZE = state_dict[first_key].shape[0] // 4
INPUT_SIZE = state_dict[first_key].shape[1]
NUM_LAYERS = len([k for k in state_dict.keys() if k.startswith("lstm_layers.") and "weight_ih_l0" in k])
OUTPUT_SIZE = len(LABEL_MAP)

print(f"[predictor] model info: input={INPUT_SIZE}, hidden={HIDDEN_SIZE}, layers={NUM_LAYERS}, output={OUTPUT_SIZE}")

class LiquidNetwork(nn.Module):
    def __init__(self, input_size, hidden_size, num_layers, output_size):
        super(LiquidNetwork, self).__init__()
        self.lstm_layers = nn.ModuleList([
            nn.LSTM(input_size if i == 0 else hidden_size, hidden_size, batch_first=True)
            for i in range(num_layers)
        ])
        self.layer_norm = nn.LayerNorm(hidden_size)
        self.fc1 = nn.Linear(hidden_size, hidden_size // 2)
        self.fc2 = nn.Linear(hidden_size // 2, output_size)
        self.relu = nn.ReLU()
        self.dropout = nn.Dropout(0.2)

    def forward(self, x):
        h = x
        for lstm in self.lstm_layers:
            h, _ = lstm(h)
        h = self.layer_norm(h[:, -1, :])
        h = self.relu(self.fc1(h))
        h = self.dropout(h)
        h = self.fc2(h)
        return h

model = LiquidNetwork(INPUT_SIZE, HIDDEN_SIZE, NUM_LAYERS, OUTPUT_SIZE)
model.load_state_dict(state_dict, strict=False)
model.to(device)
model.eval()

true_hist = deque(maxlen=200)
pred_hist = deque(maxlen=200)

def adaptive_threshold(prob_ldos):
    entropy = - (prob_ldos * np.log(prob_ldos + 1e-9) + (1 - prob_ldos) * np.log(1 - prob_ldos + 1e-9))
    if entropy > 0.6:
        return 0.8
    elif entropy > 0.4:
        return 0.7
    else:
        return 0.6


def predict_with_metrics(feature_dict):
    # assemble vector
    try:
        feat_vec = np.array([feature_dict[f] for f in FEATURE_COLUMNS], dtype=np.float32)
    except Exception:
        feat_vec = np.zeros(len(FEATURE_COLUMNS), dtype=np.float32)

    # === NEW: save the feature vector for offline re-evaluation ===
    feature_path = os.path.join(FEATURE_SAVE_DIR, f"{int(time.time()*1e6)}.npy")
    np.save(feature_path, feat_vec)
    # ==============================================================

    x = feat_vec.reshape(1, TIME_STEPS, FEATURES_PER_STEP)
    x_scaled = scaler.transform(x.reshape(1, -1)).reshape(1, TIME_STEPS, FEATURES_PER_STEP)
    x_t = torch.tensor(x_scaled, dtype=torch.float32).to(device)

    with torch.no_grad():
        logits = model(x_t)
        probs = torch.softmax(logits, dim=1).cpu().numpy()[0]
        prob_ldos = float(probs[1]) if len(probs) > 1 else float(probs[0])
        prob_normal = 1.0 - prob_ldos
        threshold = adaptive_threshold(prob_ldos)
        pred_idx = 1 if prob_ldos >= threshold else 0
        pred_label = IDX_TO_LABEL[pred_idx]

    true_hist.append(pred_idx)
    pred_hist.append(pred_idx)
    if len(pred_hist) > 5:
        try:
            p = precision_score(list(true_hist), list(pred_hist), zero_division=0)
            r = recall_score(list(true_hist), list(pred_hist), zero_division=0)
            f = f1_score(list(true_hist), list(pred_hist), zero_division=0)
        except Exception:
            p = r = f = 0.0
    else:
        p = r = f = 0.0

    return {
        "pred_label": pred_label,
        "model_label": pred_label,
        "probabilities": {"normal": prob_normal, "ldos": prob_ldos},
        "model_prob": prob_ldos,
        "precision": p,
        "recall": r,
        "f1": f,
        "features_file": feature_path,  # NEW
    }


# === NEW: post-run offline evaluation ===
def refeed_and_evaluate(pred_csv="predictions_log.csv", out_csv="final_metrics.csv"):
    """
    Post-run evaluation: refeed all saved feature vectors, compute metrics & consistency.
    """
    if not os.path.exists(pred_csv):
        print("No predictions_log.csv found.")
        return

    df = pd.read_csv(pred_csv)
    if "features_file" not in df.columns:
        print("No features_file column in log; nothing to refeed.")
        return

    # Use 'final_label' as the live label your controller logs; fallback to 'model_label' if needed
    if "final_label" in df.columns:
        y_live = df["final_label"].apply(lambda x: 1 if str(x).lower().startswith("ldos") else 0).tolist()
    elif "model_label" in df.columns:
        y_live = df["model_label"].apply(lambda x: 1 if str(x).lower().startswith("ldos") else 0).tolist()
    else:
        print("No label column ('final_label' or 'model_label') in predictions_log.csv.")
        return

    y_offline = []
    consistent = 0
    total = 0

    for i, row in df.iterrows():
        try:
            fpath = row.get("features_file", "")
            if not isinstance(fpath, str) or not os.path.exists(fpath):
                # skip rows without saved features
                continue
            total += 1
            fv = np.load(fpath)
            x = fv.reshape(1, TIME_STEPS, FEATURES_PER_STEP)
            x_scaled = scaler.transform(x.reshape(1, -1)).reshape(1, TIME_STEPS, FEATURES_PER_STEP)
            x_t = torch.tensor(x_scaled, dtype=torch.float32).to(device)
            with torch.no_grad():
                logits = model(x_t)
                probs = torch.softmax(logits, dim=1).cpu().numpy()[0]
                pred_idx = int(np.argmax(probs))
            y_offline.append(pred_idx)
            live_val = y_live[i] if i < len(y_live) else None
            if live_val is not None and pred_idx == live_val:
                consistent += 1
        except Exception as e:
            print("Offline eval error:", e)
            continue

    if not y_offline:
        print("No offline predictions made.")
        return

    # If y_live length differs because of skipped rows, align arrays
    # For simplicity compute metrics using y_live filtered to rows that had features_file and existed.
    # Build y_live_filtered
    y_live_filtered = []
    for i, row in df.iterrows():
        fpath = row.get("features_file", "")
        if isinstance(fpath, str) and os.path.exists(fpath):
            # choose final_label if available else model_label
            if "final_label" in df.columns:
                y_live_filtered.append(1 if str(row["final_label"]).lower().startswith("ldos") else 0)
            else:
                y_live_filtered.append(1 if str(row["model_label"]).lower().startswith("ldos") else 0)

    # compute metrics
    p = precision_score(y_live_filtered, y_offline, zero_division=0)
    r = recall_score(y_live_filtered, y_offline, zero_division=0)
    f = f1_score(y_live_filtered, y_offline, zero_division=0)
    acc = accuracy_score(y_live_filtered, y_offline)
    consistency = consistent / max(total, 1)

    print(f"\n=== FINAL METRICS ===\nPrecision={p:.3f} Recall={r:.3f} "
          f"F1={f:.3f} Accuracy={acc:.3f} Consistency={consistency:.3f}")

    pd.DataFrame([{
        "precision": p, "recall": r, "f1": f,
        "accuracy": acc, "consistency": consistency,
        "samples": total
    }]).to_csv(out_csv, index=False)
    print(f"Saved metrics to {out_csv}")

