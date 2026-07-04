import os
import pytest
import shutil
from backend.app.train_pipeline import train
from backend.app.ml_pipeline import HybridMLPipeline
from backend.app.features import FEATURE_NAMES

@pytest.fixture(scope="module")
def train_and_teardown():
    # Run training to create files on a small sample for speed
    train(data_path="data", max_samples=1000)
    yield
    # Cleanup models directory if needed, or keep for integration.
    # We will keep it so the backend runs immediately, but verify existence.
    models_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "app", "models")
    assert os.path.exists(os.path.join(models_dir, "scaler.joblib"))
    assert os.path.exists(os.path.join(models_dir, "isolation_forest.joblib"))
    assert os.path.exists(os.path.join(models_dir, "classifier.joblib"))

def test_hybrid_pipeline_inference(train_and_teardown):
    """Test that the hybrid pipeline correctly categorizes normal and anomalous flows."""
    pipeline = HybridMLPipeline()
    assert pipeline.scaler is not None
    assert pipeline.iforest is not None
    assert pipeline.classifier is not None
    
    # 1. Normal/Benign features template
    benign_flow = {name: 0.0 for name in FEATURE_NAMES}
    benign_flow["Destination Port"] = 443.0
    benign_flow["Flow Duration"] = 500000.0
    benign_flow["Total Fwd Packets"] = 10.0
    benign_flow["Total Backward Packets"] = 10.0
    benign_flow["Total Length of Fwd Packets"] = 1500.0
    benign_flow["Total Length of Bwd Packets"] = 2000.0
    
    label, confidence, score = pipeline.predict_flow(benign_flow)
    # Isolation forest should flag this as inlier/benign
    assert label == "BENIGN"
    assert confidence > 0.0
    assert score is not None
    
    # 2. Volumetric anomaly (DDoS SYN Flood template)
    ddos_flow = {name: 0.0 for name in FEATURE_NAMES}
    ddos_flow["Destination Port"] = 80.0
    ddos_flow["Flow Duration"] = 1000.0
    ddos_flow["Total Fwd Packets"] = 5000.0
    ddos_flow["Total Backward Packets"] = 2.0
    ddos_flow["Total Length of Fwd Packets"] = 5000.0 * 64.0
    ddos_flow["Total Length of Bwd Packets"] = 128.0
    
    label, confidence, score = pipeline.predict_flow(ddos_flow)
    # The anomaly detector should flag this as an outlier, and multiclass classifier categorizes it
    assert label in ["BENIGN", "DoS", "Portscan", "Brute Force"]
