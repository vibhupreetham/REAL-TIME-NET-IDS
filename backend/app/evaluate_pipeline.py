import os
import argparse
import numpy as np
import pandas as pd
import logging
from sklearn.metrics import classification_report, confusion_matrix

from backend.app.ml_pipeline import HybridMLPipeline
from backend.app.train_pipeline import load_and_preprocess_real_data
from backend.app.features import FEATURE_NAMES

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("netguard.evaluate")

def evaluate(data_path: str, max_samples: int = 0):
    logger.info("Initializing Evaluation Engine...")
    
    # 1. Load trained hybrid pipeline
    pipeline = HybridMLPipeline()
    if not pipeline.scaler or not pipeline.iforest or not pipeline.classifier:
        logger.error("Error: Models are not trained yet! Please run train_pipeline.py first.")
        return
        
    # 2. Load and preprocess test data
    logger.info(f"Loading evaluation dataset from: {data_path}")
    try:
        df_features, labels = load_and_preprocess_real_data(data_path, max_samples=max_samples)
    except Exception as e:
        logger.error(f"Failed to load evaluation dataset: {e}")
        return
        
    # 3. Perform 2-stage inference on the evaluation set
    # Process in batch to leverage low-level C-vectorized optimizations
    import time
    start_time = time.time()
    
    predictions = pipeline.predict_flow_batch(df_features)
        
    duration = time.time() - start_time
    avg_latency_ms = (duration / len(df_features)) * 1000.0
    
    logger.info(f"Inference completed in {duration:.2f} seconds.")
    logger.info(f"Average latency per flow: {avg_latency_ms:.6f} ms")
    
    # 4. Generate Classification Report
    # Standardize ground truth labels to match model predictions
    # Mapping ground truth labels to align with evaluation
    y_true = np.array(labels)
    y_pred = np.array(predictions)
    
    print("\n" + "="*60)
    print("           NETGUARD IDS CLASSIFICATION REPORT")
    print("="*60)
    
    # Print scikit-learn classification report
    unique_labels = sorted(list(set(y_true) | set(y_pred)))
    print(classification_report(y_true, y_pred, labels=unique_labels, zero_division=0))
    
    print("="*60)
    print("                 CONFUSION MATRIX")
    print("="*60)
    cm = confusion_matrix(y_true, y_pred, labels=unique_labels)
    cm_df = pd.DataFrame(cm, index=unique_labels, columns=unique_labels)
    print(cm_df.to_string())
    print("="*60 + "\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate NetGuard IDS model performance.")
    parser.add_argument(
        "--data", 
        type=str, 
        required=True, 
        help="Path to directory containing test CSV files or a single test CSV file."
    )
    parser.add_argument(
        "--samples", 
        type=int, 
        default=0, 
        help="Maximum samples to load for evaluation (0 for full dataset)."
    )
    
    args = parser.parse_args()
    evaluate(data_path=args.data, max_samples=args.samples)
