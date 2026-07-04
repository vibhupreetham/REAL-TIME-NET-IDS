import os
import joblib
import numpy as np
import pandas as pd
import logging
from typing import Dict, Any, Tuple

from backend.app.features import FEATURE_NAMES

logger = logging.getLogger("netguard.ml")

class HybridMLPipeline:
    """
    Two-Stage Hybrid Machine Learning Pipeline:
    Stage 1: Isolation Forest (unsupervised anomaly filter)
    Stage 2: XGBoost/RandomForest (supervised classifier)
    """
    def __init__(self):
        self.models_dir = os.path.join(os.path.dirname(__file__), "models")
        self.scaler = None
        self.iforest = None
        self.classifier = None
        
        self.label_mapping = {0: "BENIGN", 1: "DoS", 2: "Portscan", 3: "Brute Force"}
        self.anomaly_threshold = 0.08 # Dynamic threshold buffer to catch subtle attacks
        self.load_models()

    def load_models(self) -> bool:
        """Loads model artifacts from the models directory."""
        try:
            scaler_path = os.path.join(self.models_dir, "scaler.joblib")
            iforest_path = os.path.join(self.models_dir, "isolation_forest.joblib")
            classifier_path = os.path.join(self.models_dir, "classifier.joblib")
            
            if os.path.exists(scaler_path) and os.path.exists(iforest_path) and os.path.exists(classifier_path):
                self.scaler = joblib.load(scaler_path)
                self.iforest = joblib.load(iforest_path)
                self.classifier = joblib.load(classifier_path)
                logger.info("ML Models successfully loaded.")
                return True
            else:
                logger.warning("Model files not found. They need to be trained first.")
                return False
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            return False

    def predict_flow(self, features_dict: Dict[str, float]) -> Tuple[str, float]:
        """
        Executes hybrid two-stage inference on a single flow's features dictionary.
        Returns:
            Tuple[str, float]: (predicted_label, confidence_score)
        """
        # If models are not loaded, default to benign
        if not self.scaler or not self.iforest or not self.classifier:
            return "BENIGN", 1.0, 0.5

        # Construct dataframe with correct feature order
        df = pd.DataFrame([features_dict], columns=FEATURE_NAMES)
        
        try:
            # Preprocess features using fitted robust scaler
            X_scaled = self.scaler.transform(df)
            
            # --- STAGE 1: Unsupervised Anomaly Detection ---
            # decision_function returns continuous outlier scores (lower is more anomalous)
            score = self.iforest.decision_function(X_scaled)[0]
            
            if score >= self.anomaly_threshold:
                # Flow is statistically benign/normal
                return "BENIGN", 0.99, float(score)
                
            # --- STAGE 2: Supervised Classification ---
            # Flow is anomalous, determine classification category
            proba = self.classifier.predict_proba(X_scaled)[0]
            pred_class_idx = np.argmax(proba)
            confidence = float(proba[pred_class_idx])
            pred_label = self.label_mapping.get(pred_class_idx, "BENIGN")
            
            # If the classifier itself votes BENIGN despite the filter, output BENIGN
            if pred_label == "BENIGN":
                return "BENIGN", confidence, float(score)
                
            return pred_label, confidence, float(score)
            
        except Exception as e:
            logger.error(f"Inference pipeline execution error: {e}")
            return "BENIGN", 0.0, 0.5

    def predict_flow_batch(self, df_features: pd.DataFrame) -> np.ndarray:
        """
        Executes high-performance vectorized batch inference on a Pandas DataFrame.
        Leverages C-optimizations in underlying models to avoid single-row loops.
        Returns:
            np.ndarray: Array of predicted threat label strings.
        """
        if not self.scaler or not self.iforest or not self.classifier:
            return np.array(["BENIGN"] * len(df_features), dtype=object)

        try:
            # 1. Scale all rows simultaneously (Vectorized)
            X_scaled = self.scaler.transform(df_features)

            # 2. Stage 1: Batch Anomaly Detection
            # decision_function returns array of continuous outlier scores
            scores = self.iforest.decision_function(X_scaled)

            # Default all predictions to BENIGN
            predictions = np.array(["BENIGN"] * len(df_features), dtype=object)

            # 3. Stage 2: Supervised Classification on anomalies only
            # Check if anomaly score falls below our safety threshold buffer
            anomaly_indices = np.where(scores < self.anomaly_threshold)[0]
            if len(anomaly_indices) > 0:
                X_anomalies = X_scaled[anomaly_indices]
                preds = self.classifier.predict(X_anomalies) # returns array of class integers
                
                # Map integer indices back to labels
                anomaly_labels = np.array([self.label_mapping.get(idx, "BENIGN") for idx in preds])
                predictions[anomaly_indices] = anomaly_labels

            return predictions
        except Exception as e:
            logger.error(f"Batch inference execution error: {e}")
            return np.array(["BENIGN"] * len(df_features), dtype=object)

