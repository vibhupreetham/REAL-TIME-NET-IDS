import os
import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import logging

try:
    from xgboost import XGBClassifier
    XGB_AVAILABLE = True
except ImportError:
    XGB_AVAILABLE = False

from backend.app.features import FEATURE_NAMES

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("netguard.train")


def load_and_preprocess_real_data(csv_dir_path: str, max_samples: int = 0):
    """
    Loads and cleans real CIC-IDS2017 CSV files from a directory or specific path.
    Strips whitespace from column names, drops infinite/NaN values, and maps classes.
    """
    logger.info(f"Scanning for CSV files in: {csv_dir_path}")
    csv_files = []
    if os.path.isdir(csv_dir_path):
        for f in os.listdir(csv_dir_path):
            if f.endswith(".csv"):
                csv_files.append(os.path.join(csv_dir_path, f))
    elif os.path.isfile(csv_dir_path) and csv_dir_path.endswith(".csv"):
        csv_files.append(csv_dir_path)
        
    if not csv_files:
        raise FileNotFoundError(f"No CSV dataset files found at path: {csv_dir_path}")
        
    dfs = []
    for file_path in csv_files:
        logger.info(f"Loading CSV: {os.path.basename(file_path)}")
        # Load a chunk or the entire file
        df_temp = pd.read_csv(file_path)
        
        # Clean column names (CIC-IDS2017 contains spaces like ' Bwd Packet Length Std')
        df_temp.columns = df_temp.columns.str.strip()
        
        # Keep only required features + Label
        cols_to_keep = [col for col in FEATURE_NAMES if col in df_temp.columns]
        if "Label" in df_temp.columns:
            cols_to_keep.append("Label")
            
        df_temp = df_temp[cols_to_keep]
        dfs.append(df_temp)
        
    df = pd.concat(dfs, ignore_index=True)
    logger.info(f"Loaded total of {len(df)} raw rows. Cleaning dataset...")
    
    # Handle infinite and NaN values (highly common in network rate columns under division by zero)
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    
    # Map labels to our standard labels
    # Real dataset has multiple DoS variants (DoS Hulk, DoS GoldenEye, Heartbleed) and Patator brute force
    raw_labels = df["Label"].astype(str)
    mapped_labels = []
    
    for lbl in raw_labels:
        lbl_upper = lbl.upper().strip()
        if "BENIGN" in lbl_upper:
            mapped_labels.append("BENIGN")
        elif any(dos in lbl_upper for dos in ["DOS", "HULK", "GOLDENEYE", "SLOWLORIS", "HEARTBLEED"]):
            mapped_labels.append("DoS")
        elif "PORT" in lbl_upper:
            mapped_labels.append("Portscan")
        elif any(bf in lbl_upper for bf in ["PATATOR", "BRUTE", "FTP", "SSH"]):
            mapped_labels.append("Brute Force")
        else:
            mapped_labels.append("BENIGN") # Default minor or unknown classes to BENIGN or ignore
            
    df["Mapped_Label"] = mapped_labels
    df.drop(columns=["Label"], errors="ignore", inplace=True)
    
    # Check that all features are present
    for feat in FEATURE_NAMES:
        if feat not in df.columns:
            logger.warning(f"Feature '{feat}' not found in raw CSV, filling with 0.0")
            df[feat] = 0.0
            
    # Sample data to protect memory boundaries
    if max_samples > 0 and len(df) > max_samples:
        logger.info(f"Sampling dataset down from {len(df)} to {max_samples} for local CPU efficiency.")
        # Perform stratified sampling to preserve minority attack classes
        df = df.groupby("Mapped_Label", group_keys=False).apply(
            lambda x: x.sample(min(len(x), max_samples // 4), random_state=42)
        )
        
    labels = df["Mapped_Label"].values
    df_features = df[FEATURE_NAMES]
    
    logger.info(f"Dataset preprocessed. Class counts: {pd.Series(labels).value_counts().to_dict()}")
    return df_features, labels

def train(data_path: str = "data", max_samples: int = 0):
    """
    Trains the 2-stage hybrid classifier models on real CSV data.
    Implements a strict 80/20 train/test split to prevent data leakage and evaluate performance.
    """
    if not data_path:
        raise ValueError("A valid data_path containing the CIC-IDS2017 CSV files must be specified.")
        
    logger.info(f"Starting model training using REAL data from: {data_path}")
    df, labels = load_and_preprocess_real_data(data_path, max_samples=max_samples)
    
    # 1. Stratified Train/Test Split (80% Train, 20% Holdout Validation Test)
    logger.info("Performing 80/20 train-test split...")
    df_train, df_test, y_train, y_test = train_test_split(
        df, labels, test_size=0.20, stratify=labels, random_state=42
    )
    logger.info(f"Training partition size: {len(df_train)} rows")
    logger.info(f"Held-out validation test partition size: {len(df_test)} rows")
        
    # 2. Fit Robust Scaler ONLY on the training features (leakage-free)
    logger.info("Fitting RobustScaler on training partition...")
    scaler = RobustScaler()
    X_train_scaled = scaler.fit_transform(df_train)
    X_test_scaled = scaler.transform(df_test)
    
    # 3. Stage 1: Isolation Forest (unsupervised outlier filter)
    # Isolation Forest is trained exclusively on benign training data
    logger.info("Training Stage 1 Isolation Forest...")
    benign_mask = (y_train == "BENIGN")
    X_train_benign = X_train_scaled[benign_mask]
    
    # contamination represents expected rate of anomalous flows
    iforest = IsolationForest(contamination=0.20, random_state=42, n_jobs=-1)
    iforest.fit(X_train_benign)
    
    # 4. Stage 2: Supervised threat classifier (XGBoost or RandomForest)
    logger.info("Training Stage 2 Multi-Class Classifier...")
    # Map labels to integers for supervised classifiers
    label_mapping = {"BENIGN": 0, "DoS": 1, "Portscan": 2, "Brute Force": 3}
    y_train_encoded = np.array([label_mapping[l] for l in y_train])
    
    # Determine imbalance mitigation strategy based on scale
    use_smote = (max_samples > 0 and max_samples < 200000)
    
    X_resampled, y_resampled = X_train_scaled, y_train_encoded
    if use_smote:
        logger.info("Applying SMOTE to balance class representation...")
        try:
            from imblearn.over_sampling import SMOTE
            smote = SMOTE(random_state=42)
            X_resampled, y_resampled = smote.fit_resample(X_train_scaled, y_train_encoded)
            logger.info(f"Class distribution after SMOTE: {pd.Series(y_resampled).value_counts().to_dict()}")
        except Exception as e:
            logger.warning(f"Could not apply SMOTE ({e}). Training on raw distribution.")
    else:
        logger.info("Bypassing SMOTE due to dataset scale. Using mathematical Class Weighting.")
        
    if XGB_AVAILABLE:
        logger.info("Using XGBoost Classifier.")
        sample_weight = None
        if not use_smote:
            from sklearn.utils.class_weight import compute_sample_weight
            sample_weight = compute_sample_weight(class_weight="balanced", y=y_train_encoded)
            logger.info("Computed balanced sample weights for XGBoost fit.")
            
        classifier = XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            random_state=42,
            n_jobs=-1
        )
        
        if sample_weight is not None:
            classifier.fit(X_resampled, y_resampled, sample_weight=sample_weight)
        else:
            classifier.fit(X_resampled, y_resampled)
    else:
        logger.info("XGBoost not available. Falling back to RandomForestClassifier.")
        classifier = RandomForestClassifier(
            n_estimators=100, 
            random_state=42, 
            n_jobs=-1,
            class_weight="balanced" if not use_smote else None
        )
        classifier.fit(X_resampled, y_resampled)
    
    # Save model files
    models_dir = os.path.join(os.path.dirname(__file__), "models")
    os.makedirs(models_dir, exist_ok=True)
    
    joblib.dump(scaler, os.path.join(models_dir, "scaler.joblib"))
    joblib.dump(iforest, os.path.join(models_dir, "isolation_forest.joblib"))
    joblib.dump(classifier, os.path.join(models_dir, "classifier.joblib"))
    
    logger.info(f"Models successfully trained and saved in {models_dir}")
    
    # 5. Immediate Holdout Validation (Data Leakage Free)
    logger.info("Evaluating models on 20% held-out test split...")
    anomaly_threshold = 0.08
    scores = iforest.decision_function(X_test_scaled)
    
    predictions = np.array(["BENIGN"] * len(df_test), dtype=object)
    anomaly_indices = np.where(scores < anomaly_threshold)[0]
    
    if len(anomaly_indices) > 0:
        X_anomalies = X_test_scaled[anomaly_indices]
        preds = classifier.predict(X_anomalies) # yields integer array
        
        reverse_mapping = {0: "BENIGN", 1: "DoS", 2: "Portscan", 3: "Brute Force"}
        anomaly_labels = np.array([reverse_mapping.get(idx, "BENIGN") for idx in preds])
        predictions[anomaly_indices] = anomaly_labels
        
    print("\n" + "="*60)
    print("      NETGUARD IDS 80/20 HOLDOUT VALIDATION REPORT")
    print("="*60)
    unique_labels = sorted(list(set(y_test) | set(predictions)))
    print(classification_report(y_test, predictions, labels=unique_labels, zero_division=0))
    print("="*60)
    print("                 CONFUSION MATRIX")
    print("="*60)
    cm = confusion_matrix(y_test, predictions, labels=unique_labels)
    cm_df = pd.DataFrame(cm, index=unique_labels, columns=unique_labels)
    print(cm_df.to_string())
    print("="*60 + "\n")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Train NetGuard IDS 2-stage hybrid model.")
    parser.add_argument(
        "--data", 
        type=str, 
        required=True, 
        help="Path to a directory containing CIC-IDS2017 CSV files or a single CSV file."
    )
    parser.add_argument(
        "--samples", 
        type=int, 
        default=0, 
        help="Maximum number of samples to load and preprocess (0 to train on the complete dataset)."
    )
    
    args = parser.parse_args()
    
    # Train the hybrid model using CLI params
    train(data_path=args.data, max_samples=args.samples)

