import time
import random
import logging
from typing import Dict, Any, Generator

try:
    import nfstream
    NFSTREAM_AVAILABLE = True
except ImportError:
    NFSTREAM_AVAILABLE = False

try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from backend.app.features import FEATURE_NAMES

logger = logging.getLogger("netguard.capture")

class FlowCaptureEngine:
    """
    Handles flow-level network ingestion.
    - In Linux environments: Aggregates packets using C-based NFStreamer.
    - In macOS environments: Integrates a Scapy-based live sniffer or falls back to simulation.
    """
    def __init__(self, interface: str = None, simulation_mode: bool = True):
        self.interface = interface
        self.simulation_mode = simulation_mode
        
        if self.simulation_mode:
            logger.info("Initializing FlowCaptureEngine in SIMULATION mode.")
            self._init_simulator()
        else:
            logger.info(f"Initializing FlowCaptureEngine in LIVE mode on interface: {self.interface or 'default'}")
            if NFSTREAM_AVAILABLE:
                self._init_nfstream()
            elif SCAPY_AVAILABLE:
                self._init_scapy()
            else:
                logger.error("No live capture libraries available (nfstream or scapy). Falling back to simulation.")
                self.simulation_mode = True
                self._init_simulator()

    def _init_simulator(self):
        self.attack_types = ["BENIGN", "DoS", "Portscan", "Brute Force"]
        self.local_ips = [f"192.168.1.{i}" for i in range(10, 100)]
        self.target_ips = ["10.0.0.5", "10.0.0.10", "10.0.0.22", "8.8.8.8"]
        self.ports = [80, 443, 22, 21, 8080]

    def _init_nfstream(self):
        try:
            self.streamer = nfstream.NFStreamer(
                source=self.interface,
                promiscuous=True,
                idle_timeout=120,
                active_timeout=1800
            )
            logger.info("NFStreamer live capturing initialized.")
        except Exception as e:
            logger.error(f"Failed to initialize NFStreamer: {e}. Falling back to simulation.")
            self.simulation_mode = True
            self._init_simulator()

    def _init_scapy(self):
        import queue
        self.packet_queue = queue.Queue()
        self.active_flows = {}
        logger.info("Scapy live capturing initialized.")

    def _scapy_packet_handler(self, packet):
        try:
            if not packet.haslayer(IP):
                return
            ip = packet[IP]
            src_ip = ip.src
            dst_ip = ip.dst
            
            protocol = 6 # Default TCP
            src_port = 0
            dst_port = 0
            payload_len = 0
            flags_str = ""
            
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                protocol = 6
                payload_len = len(tcp.payload)
                flags_str = str(tcp.flags)
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                protocol = 17
                payload_len = len(udp.payload)
            else:
                return # ignore non-TCP/UDP for now
                
            flow_key = (src_ip, src_port, dst_ip, dst_port, protocol)
            now = time.time()
            
            if flow_key not in self.active_flows:
                self.active_flows[flow_key] = {
                    "start_time": now,
                    "last_time": now,
                    "fwd_packets": 1.0,
                    "fwd_bytes": float(payload_len),
                    "flags": flags_str
                }
            else:
                flow = self.active_flows[flow_key]
                flow["fwd_packets"] += 1.0
                flow["fwd_bytes"] += float(payload_len)
                flow["last_time"] = now
                
            flow_data = self.active_flows[flow_key]
            duration = (now - flow_data["start_time"]) * 1000000.0 # microseconds
            
            feats = {name: 0.0 for name in FEATURE_NAMES}
            feats["Destination Port"] = float(dst_port)
            feats["Flow Duration"] = max(1.0, duration)
            feats["Total Fwd Packets"] = flow_data["fwd_packets"]
            feats["Total Length of Fwd Packets"] = flow_data["fwd_bytes"]
            
            if flow_data["fwd_packets"] > 0:
                feats["Fwd Packet Length Mean"] = flow_data["fwd_bytes"] / flow_data["fwd_packets"]
            
            # Estimate throughput metrics
            feats["Flow Packets/s"] = flow_data["fwd_packets"] / max(0.0001, (now - flow_data["start_time"]))
            feats["Flow Bytes/s"] = flow_data["fwd_bytes"] / max(0.0001, (now - flow_data["start_time"]))
            
            # Map basic flags to model features
            if "S" in flow_data["flags"]:
                feats["SYN Flag Count"] = 1.0
            if "R" in flow_data["flags"]:
                feats["RST Flag Count"] = 1.0
            if "A" in flow_data["flags"]:
                feats["ACK Flag Count"] = 1.0
                
            record = {
                "meta": {
                    "timestamp": now,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol
                },
                "features": feats
            }
            self.packet_queue.put(record)
            
            # Guard dictionary memory size from bloating
            if len(self.active_flows) > 500:
                self.active_flows = {k: v for k, v in self.active_flows.items() if v["last_time"] > now - 10.0}
                
        except Exception as e:
            pass

    def _run_scapy_sniff(self):
        try:
            # Sniff packet streams (requires administrative root privileges or /dev/bpf write access)
            sniff(iface=self.interface, filter="ip and (tcp or udp)", store=False, prn=self._scapy_packet_handler)
        except Exception as e:
            logger.error(f"Scapy sniffing thread encountered an error: {e}")

    def _generate_mock_flow(self) -> Dict[str, Any]:
        """Generates a realistic flow record for simulation."""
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

        feats = {name: 0.0 for name in FEATURE_NAMES}
        feats["Destination Port"] = float(dst_port)

        if flow_type == "BENIGN":
            feats["Flow Duration"] = float(random.randint(10000, 5000000))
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
            dst_ip = "10.0.0.5"
            dst_port = 80
            protocol = 6
            feats["Destination Port"] = 80.0
            feats["Flow Duration"] = float(random.randint(500, 5000))
            feats["Total Fwd Packets"] = float(random.randint(500, 5000))
            feats["Total Backward Packets"] = float(random.randint(0, 5))
            feats["Total Length of Fwd Packets"] = feats["Total Fwd Packets"] * 64.0
            feats["Total Length of Bwd Packets"] = feats["Total Backward Packets"] * 64.0
            feats["Fwd Packet Length Mean"] = 64.0
            feats["Bwd Packet Length Mean"] = 64.0 if feats["Total Backward Packets"] > 0 else 0.0
            feats["Flow Packets/s"] = feats["Total Fwd Packets"] / (feats["Flow Duration"] / 1000000.0)
            feats["Flow Bytes/s"] = feats["Total Length of Fwd Packets"] / (feats["Flow Duration"] / 1000000.0)
            feats["Flow IAT Mean"] = feats["Flow Duration"] / feats["Total Fwd Packets"]
            feats["SYN Flag Count"] = float(random.choice([0, 1]))
            feats["RST Flag Count"] = float(random.choice([0, 1]))
            
        elif flow_type == "Portscan":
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

        return {
            "meta": {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "timestamp": time.time(),
                "simulated_label": flow_type
            },
            "features": feats
        }

    def start_capture(self) -> Generator[Dict[str, Any], None, None]:
        """Yields network flows continuously."""
        if self.simulation_mode:
            while True:
                yield self._generate_mock_flow()
                time.sleep(random.uniform(0.1, 0.8))
        else:
            if NFSTREAM_AVAILABLE:
                logger.info("Yielding flows from NFStreamer...")
                for flow in self.streamer:
                    feats = {name: 0.0 for name in FEATURE_NAMES}
                    try:
                        feats["Destination Port"] = float(flow.dst_port)
                        feats["Flow Duration"] = float(flow.bidirectional_duration_ms * 1000)
                        feats["Total Fwd Packets"] = float(flow.src2dst_packets)
                        feats["Total Backward Packets"] = float(flow.dst2src_packets)
                        feats["Total Length of Fwd Packets"] = float(flow.src2dst_bytes)
                        feats["Total Length of Bwd Packets"] = float(flow.dst2src_bytes)
                        feats["Fwd Packet Length Mean"] = float(flow.src2dst_bytes / max(1, flow.src2dst_packets))
                        feats["Bwd Packet Length Mean"] = float(flow.dst2src_bytes / max(1, flow.dst2src_packets))
                        
                        duration_sec = flow.bidirectional_duration_ms / 1000.0
                        if duration_sec > 0:
                            feats["Flow Packets/s"] = float(flow.bidirectional_packets / duration_sec)
                            feats["Flow Bytes/s"] = float(flow.bidirectional_bytes / duration_sec)
                    except Exception as e:
                        logger.warning(f"Error mapping NFStream flow: {e}")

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
            elif SCAPY_AVAILABLE:
                import threading
                sniff_thread = threading.Thread(target=self._run_scapy_sniff, daemon=True)
                sniff_thread.start()
                logger.info("Scapy background live sniffer thread started.")
                
                while True:
                    try:
                        record = self.packet_queue.get(timeout=1.0)
                        yield record
                    except Exception:
                        continue
