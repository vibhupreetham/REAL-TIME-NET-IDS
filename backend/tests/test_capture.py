import pytest
from backend.app.capture import FlowCaptureEngine
from backend.app.features import FEATURE_NAMES

def test_capture_generator_structure():
    """Verify that FlowCaptureEngine yields records with appropriate structure and keys."""
    # Force simulation mode for tests
    engine = FlowCaptureEngine(simulation_mode=True)
    
    # Grab the first generated flow
    generator = engine.start_capture()
    flow = next(generator)
    
    # Assert top-level structure
    assert "meta" in flow
    assert "features" in flow
    
    # Assert metadata fields
    meta = flow["meta"]
    assert "src_ip" in meta
    assert "dst_ip" in meta
    assert "src_port" in meta
    assert "dst_port" in meta
    assert "protocol" in meta
    assert "timestamp" in meta
    assert "simulated_label" in meta
    
    # Assert features completeness
    features = flow["features"]
    for feature_name in FEATURE_NAMES:
        assert feature_name in features
        assert isinstance(features[feature_name], float)
