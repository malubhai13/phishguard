import json
import numpy as np
import sys
import os
import joblib
from pathlib import Path

# Add project root to sys.path so we can import app.features
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.features import extract, FEATURE_NAMES

def _build_tree(tree, node_id=0):
    """
    Recursively builds a dict-based representation of a single decision tree.
    """
    if tree.children_left[node_id] == -1 and tree.children_right[node_id] == -1:
        # leaf node
        return {
            "feature": -2,
            "threshold": -2,
            "left": -1,
            "right": -1,
            "value": tree.value[node_id].tolist()[0]
        }
    
    return {
        "feature": int(tree.feature[node_id]),
        "threshold": float(tree.threshold[node_id]),
        "left": _build_tree(tree, tree.children_left[node_id]),
        "right": _build_tree(tree, tree.children_right[node_id]),
        "value": tree.value[node_id].tolist()[0]
    }

def export_tree_flat(tree):
    t = tree.tree_
    nodes = []
    for i in range(t.node_count):
        node = {
            "feature": int(t.feature[i]),         # -2 means leaf
            "threshold": float(t.threshold[i]),
            "left": int(t.children_left[i]),
            "right": int(t.children_right[i]),
            # class counts at this node: [[count_class0, count_class1]]
            "value": [float(t.value[i][0][0]), float(t.value[i][0][1])],
        }
        nodes.append(node)
    return nodes

def export_rf_to_json(model, out_path):
    print("Exporting Random Forest model to JSON format...")
    
    # ── Export each decision tree ─────────────────────────────────────────────
    trees = [export_tree_flat(est) for est in model.estimators_]

    # ── Feature importances ───────────────────────────────────────────────────
    importances = model.feature_importances_.tolist()

    # ── Build final JSON ──────────────────────────────────────────────────────
    model_json = {
        "n_estimators": len(trees),
        "n_features": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "feature_importances": importances,
        "scaler": None, # Removed scaler, not needed for Random Forest
        "trees": trees,
    }

    with open(out_path, "w") as f:
        json.dump(model_json, f)

    size_kb = out_path.stat().st_size / 1024
    print(f"[OK] Exported {len(trees)} trees ({len(FEATURE_NAMES)} features) -> {out_path}")
    print(f"     File size: {size_kb:.1f} KB")

    # ── Quick sanity check: compare Python vs JSON predictions ───────────────
    test_urls = [
        "https://www.google.com/search?q=python",
        "http://secure-paypal-login.xyz/account/verify?id=12345",
        "https://github.com/scikit-learn/scikit-learn",
        "http://192.168.1.1/banking/signin.php?user=update",
    ]

    print("\n-- Sanity Check: Python model vs JSON export --")
    for url in test_urls:
        feats = extract(url)
        feat_arr = np.array(feats).reshape(1, -1)
        
        # Python prediction
        py_prob = model.predict_proba(feat_arr)[0][1]
        
        # JSON logic prediction
        json_probs = []
        for tree_nodes in model_json["trees"]:
            node_idx = 0
            while True:
                node = tree_nodes[node_idx]
                if node["feature"] == -2: # Leaf
                    val = node["value"]
                    json_probs.append(val[1] / sum(val))
                    break
                
                if feats[node["feature"]] <= node["threshold"]:
                    node_idx = node["left"]
                else:
                    node_idx = node["right"]
        
        json_prob = sum(json_probs) / len(json_probs)
        
        label = "phishing" if py_prob > 0.5 else "legit"
        match = "[PASS]" if abs(py_prob - json_prob) < 0.01 else "[FAIL]"
        print(f"  {match} {label:<10} Python={py_prob:.4f} JSON={json_prob:.4f}  <- {url}")

if __name__ == "__main__":
    MODEL_DIR = Path(__file__).parent
    try:
        model = joblib.load(MODEL_DIR / "phishing_model.pkl")
    except Exception as e:
        print(f"Error loading phishing_model.pkl: {e}")
        sys.exit(1)
        
    export_rf_to_json(model, MODEL_DIR / "model.json")
