import time
import random
import logging
from typing import Dict, Any, Generator

try:
    import nfstream
    NFSTREAM_AVAILABLE = True
except ImportError:
    NFSTREAM_AVAILABLE = False

from backend.app.features import FEATURE_NAMES

logger = logging.getLogger("netguard.capture")

class FlowCaptureEngine:
    """
    Handles flow-level ingestion.
    In Linux environments with permissions, aggregates packets using C-based NFStream.
    In macOS or local environments, falls back to a realistic network traffic simulator.
    """
    def __init__(self, interface: str = None, simulation_mode: bool = True):
        self.interface = interface
        # Force simulation if nfstream is not installed
        self.simulation_mode = simulation_mode or not NFSTREAM_AVAILABLE
        
        if self.simulation_mode:
            logger.info("Initializing FlowCaptureEngine in SIMULATION mode.")
            self._init_simulator()
        else:
            logger.info(f"Initializing FlowCaptureEngine in LIVE mode on interface: {self.interface or 'default'}")
            self._init_nfstream()

    def _init_simulator(self):
        self.attack_types = ["BENIGN", "DoS", "Portscan", "Brute Force"]
        self.local_ips = [f"192.168.1.{i}" for i in range(10, 100)]
        self.target_ips = ["10.0.0.5", "10.0.0.10", "10.0.0.22", "8.8.8.8"]
        self.ports = [80, 443, 22, 21, 8080]

    def _init_nfstream(self):
        # We configure a live NFStreamer
        # In production, this binds to the raw network interface
        try:
            self.streamer = nfstream.NFStreamer(
                source=self.interface,
                promiscuous=True,
                idle_timeout=120,
                active_timeout=1800
            )
        except Exception as e:
            logger.error(f"Failed to initialize NFStreamer: {e}. Falling back to simulation.")
            self.simulation_mode = True
            self._init_simulator()

    def _generate_mock_flow(self) -> Dict[str, Any]:
        """Generates a realistic flow record for simulation."""
        # Randomly decide category (mostly benign, occasionally attack)
        flow_type = random.choices(
            self.attack_types,
            weights=[0.85, 0.08, 0.05, 0.02],
            k=1
        )[0]

        src_ip = random.choice(self.local_ips)
        dst_ip = random.choice(self.target_ips)
        src_port = random.randint(32768, 65535)
        dst_port = random.choice(self.ports)
        protocol = random.choice([6, 17]) # TCP (6) or UDP (17)

        # Build feature dict
        feats = {name: 0.0 for name in FEATURE_NAMES}
        feats["Destination Port"] = float(dst_port)

        if flow_type == "BENIGN":
            # Normal HTTP/S flow
            feats["Flow Duration"] = float(random.randint(10000, 5000000)) # 10ms to 5s
            feats["Total Fwd Packets"] = float(random.randint(2, 20))
            feats["Total Backward Packets"] = float(random.randint(1, 20))
            feats["Total Length of Fwd Packets"] = float(random.randint(100, 5000))
            feats["Total Length of Bwd Packets"] = float(random.randint(100, 10000))
            feats["Fwd Packet Length Mean"] = feats["Total Length of Fwd Packets"] / feats["Total Fwd Packets"]
            feats["Bwd Packet Length Mean"] = feats["Total Length of Bwd Packets"] / feats["Total Backward Packets"]
            feats["Flow Packets/s"] = (feats["Total Fwd Packets"] + feats["Total Backward Packets"]) / (feats["Flow Duration"] / 1000000.0)
            feats["Flow Bytes/s"] = (feats["Total Length of Fwd Packets"] + feats["Total Length of Bwd Packets"]) / (feats["Flow Duration"] / 1000000.0)
            feats["Flow IAT Mean"] = feats["Flow Duration"] / (feats["Total Fwd Packets"] + feats["Total Backward Packets"])
            feats["ACK Flag Count"] = 1.0
            feats["SYN Flag Count"] = 1.0
            feats["FIN Flag Count"] = random.choice([0.0, 1.0])
            
        elif flow_type == "DoS":
            # DoS: High volume, short duration, high forward packet counts, standard small payloads (SYN/RST flood)
            dst_ip = "10.0.0.5" # Focus DoS on a specific target
            dst_port = 80
            protocol = 6
            feats["Destination Port"] = 80.0
            feats["Flow Duration"] = float(random.randint(500, 5000)) # very short
            feats["Total Fwd Packets"] = float(random.randint(500, 5000)) # heavy volume
            feats["Total Backward Packets"] = float(random.randint(0, 5))
            feats["Total Length of Fwd Packets"] = feats["Total Fwd Packets"] * 64.0 # small packet size
            feats["Total Length of Bwd Packets"] = feats["Total Backward Packets"] * 64.0
            feats["Fwd Packet Length Mean"] = 64.0
            feats["Bwd Packet Length Mean"] = 64.0 if feats["Total Backward Packets"] > 0 else 0.0
            feats["Flow Packets/s"] = feats["Total Fwd Packets"] / (feats["Flow Duration"] / 1000000.0)
            feats["Flow Bytes/s"] = feats["Total Length of Fwd Packets"] / (feats["Flow Duration"] / 1000000.0)
            feats["Flow IAT Mean"] = feats["Flow Duration"] / feats["Total Fwd Packets"]
            feats["SYN Flag Count"] = float(random.choice([0, 1]))
            feats["RST Flag Count"] = float(random.choice([0, 1]))
            
        elif flow_type == "Portscan":
            # Portscan: Single pack flows targetting sequential ports
            dst_ip = "10.0.0.10"
            dst_port = random.randint(1, 1024)
            feats["Destination Port"] = float(dst_port)
            protocol = 6
            feats["Flow Duration"] = 1.0
            feats["Total Fwd Packets"] = 1.0
            feats["Total Backward Packets"] = 0.0
            feats["Total Length of Fwd Packets"] = 40.0
            feats["Total Length of Bwd Packets"] = 0.0
            feats["Fwd Packet Length Mean"] = 40.0
            feats["Flow Packets/s"] = 1000000.0
            feats["Flow Bytes/s"] = 40000000.0
            feats["SYN Flag Count"] = 1.0
            
        elif flow_type == "Brute Force":
            # Brute Force: SSH (22) or FTP (21) dictionary attack
            dst_port = random.choice([21, 22])
            feats["Destination Port"] = float(dst_port)
            protocol = 6
            feats["Flow Duration"] = float(random.randint(100000, 3000000))
            feats["Total Fwd Packets"] = float(random.randint(10, 40))
            feats["Total Backward Packets"] = float(random.randint(10, 40))
            feats["Total Length of Fwd Packets"] = float(random.randint(800, 3000))
            feats["Total Length of Bwd Packets"] = float(random.randint(800, 3000))
            feats["Flow Packets/s"] = (feats["Total Fwd Packets"] + feats["Total Backward Packets"]) / (feats["Flow Duration"] / 1000000.0)
            feats["Flow IAT Mean"] = feats["Flow Duration"] / (feats["Total Fwd Packets"] + feats["Total Backward Packets"])
            feats["PSH Flag Count"] = float(random.randint(2, 10))
            feats["ACK Flag Count"] = float(feats["Total Fwd Packets"])

        # Construct return structure
        return {
            "meta": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "timestamp": time.time(),
                "simulated_label": flow_type # Only for testing/verification
            },
            "features": feats
        }

    def start_capture(self) -> Generator[Dict[str, Any], None, None]:
        """
        Yields flow dicts containing metadata and the standard features.
        Yields continuously.
        """
        if self.simulation_mode:
            while True:
                yield self._generate_mock_flow()
                # Yield at dynamic interval to simulate realistic traffic rates
                time.sleep(random.uniform(0.1, 0.8))
        else:
            # NFStream processing
            for flow in self.streamer:
                # Map NFStream flow attributes to our 78 feature dictionary
                feats = {name: 0.0 for name in FEATURE_NAMES}
                
                try:
                    # Simple attributes mapping
                    feats["Destination Port"] = float(flow.dst_port)
                    feats["Flow Duration"] = float(flow.bidirectional_duration_ms * 1000) # ms to us
                    feats["Total Fwd Packets"] = float(flow.src2dst_packets)
                    feats["Total Backward Packets"] = float(flow.dst2src_packets)
                    feats["Total Length of Fwd Packets"] = float(flow.src2dst_bytes)
                    feats["Total Length of Bwd Packets"] = float(flow.dst2src_bytes)
                    
                    # NFStream offers mean/min/max. Std devs are estimated or default to 0 if not present
                    feats["Fwd Packet Length Mean"] = float(flow.src2dst_bytes / max(1, flow.src2dst_packets))
                    feats["Bwd Packet Length Mean"] = float(flow.dst2src_bytes / max(1, flow.dst2src_packets))
                    
                    duration_sec = flow.bidirectional_duration_ms / 1000.0
                    if duration_sec > 0:
                        feats["Flow Packets/s"] = float(flow.bidirectional_packets / duration_sec)
                        feats["Flow Bytes/s"] = float(flow.bidirectional_bytes / duration_sec)
                    
                    # Flag mapping
                    # Note: nfstream provides basic counts or flags depending on protocol.
                    # We fill flags based on TCP flags if protocol is TCP (6)
                    # For simplity, default mapping is used
                    
                except Exception as e:
                    logger.warning(f"Error mapping NFStream flow attributes: {e}")

                yield {
                    "meta": {
                        "src_ip": flow.src_ip,
                        "dst_ip": flow.dst_ip,
                        "src_port": flow.src_port,
                        "dst_port": flow.dst_port,
                        "protocol": flow.protocol,
                        "timestamp": flow.bidirectional_first_seen_ms / 1000.0
                    },
                    "features": feats
                }
