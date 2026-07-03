# NetGuard IDS: Real-Time ML Network Intrusion Detection System

NetGuard IDS is a proactive, behavioral-based network intrusion detection system designed to analyze network flow characteristics in real-time, replacing legacy signature-based defenses (like Snort or Suricata) that fail against zero-day exploits and encrypted payloads. By focusing on network flow metadata (temporal patterns, volume statistics) rather than individual packet payloads, it significantly reduces computational overhead and scales seamlessly on encrypted traffic.

---

## 1. System Architecture & Components

```mermaid
graph TD
    A[Physical Network Interface] -->|Raw Packets| B(NFStream / Kernel Aggregator)
    B -->|5-Tuple Flow Slices| C(Asynchronous Ingestion Worker)
    C -->|Flow Features| D[Hybrid Machine Learning Pipeline]
    
    subgraph ML Pipeline
        D --> E[Stage 1: Isolation Forest Anomaly Filter]
        E -->|Anomalous Flows Only| F[Stage 2: XGBoost Multi-Class Classifier]
        E -->|Benign Flows| G[Discard/Log Benign]
    end
    
    F -->|Threat Alert JSON| H[Thread-Safe asyncio.Queue]
    H -->|Non-blocking Retrieve| I[FastAPI Event Loop]
    I -->|WebSocket Persistent Push| J[React Live Telemetry Dashboard]
```

### 1.1 Project Overview & Objective
* **Goal**: Build an intelligent behavioral detection framework to identify malicious activity in high-throughput streams.
* **Core Concept**: Analyze bidirectional network flows (Source/Dest IP, Source/Dest Port, Protocol, TCP flags, packet sizes, inter-arrival times) rather than deep packet payload inspection. This provides security validation even for TLS-encrypted traffic and minimizes CPU utilization.

### 1.2 Data Ingestion & Flow Extraction
* **The Challenge**: Standard Python packet capture tools (e.g., Scapy, PyShark) are built for offline PCAP files. In real-time production, they crash or drop packets under high throughput due to Python's Global Interpreter Lock (GIL). Dropping packets degrades the statistical integrity of flow metrics (e.g., standard deviation of packet intervals), leading to classification errors.
* **The Solution**:
  * **NFStream**: We utilize a native C-based flow computation engine that shifts packet aggregation and metering down to the kernel level (bypassing the Python GIL).
  * **Flow Metering**: Packets are metered into bidirectional 5-tuple flows (Source IP, Destination IP, Source Port, Destination Port, Protocol).
  * **State Management**: Flows are forcefully sliced and exported to the ML pipeline based on:
    * **Idle Timeout** (120s of inactivity)
    * **Active Timeout** (prevents long-lived tunnels, like VPNs or C2 beacons, from evading detection indefinitely)
    * **Termination Flags** (TCP FIN/RST flags immediately close and export the flow state).

### 1.3 Feature Engineering & Preprocessing
* **Dataset**: Trained on the benchmark **CIC-IDS2017** dataset, containing diverse attack vectors (DDoS, Brute Force, Web Attacks, Infiltration) and 80+ network flow features.
* **Robust Normalization**: Network traffic features are heavily skewed (e.g., a volumetric DDoS flood will have packet counts in the millions, while benign traffic has single digits). Min-max or standard scaling would compress normal traffic into micro-ranges, rendering normal behavior indistinguishable. We use **Robust Scaling** (Median and Interquartile Range) to remain resilient to extreme outliers.
* **Handling Class Imbalance**: Real-world network data is extremely skewed (>90% benign). Models trained on raw distributions exhibit high accuracy but fail to identify actual threats. We utilize **SMOTE** (Synthetic Minority Oversampling Technique) to generate synthetic attack samples, establishing robust decision boundaries for minority classes during training.

### 1.4 Hybrid Machine Learning Pipeline
* **Stage 1: Unsupervised Anomaly Detection (The Filter)**
  * **Algorithm**: Isolation Forest (Logarithmic time complexity, explicitly partitions data anomalies using random decision trees).
  * **Why not One-Class SVM?** One-Class SVM computes distance to a hyperplane in high-dimensional space, scaling quadratically with the number of samples ($O(N^2)$ or $O(N^3)$). This creates severe CPU bottlenecks and unacceptable latency. Isolation Forest is highly parallelizable and performs in $O(N \log N)$ or better for inference.
* **Stage 2: Supervised Multi-Class Classification (The Identifier)**
  * **Algorithm**: XGBoost / Random Forest.
  * **Purpose**: Categorizes the exact nature of the attack (e.g., Portscan, DDoS, Botnet). XGBoost sequentially constructs trees using gradient boosting to minimize residual errors, assigning higher weights to previously misclassified samples.
* **Evaluation Metric**: Precision, Recall, and F1-Score are prioritized. High Recall ensures critical security threats are never missed; high Precision prevents alert fatigue for operations center (SOC) analysts.

### 1.5 Asynchronous Backend (FastAPI)
* **The Architectural Bottleneck**: Network I/O is non-blocking, but executing `predict()` on XGBoost models is a CPU-bound, strictly synchronous operation. If run directly inside FastAPI's main ASGI thread, it halts the event loop, causing dropped WebSocket frames and timing out HTTP requests.
* **The Decoupled Solution**:
  * **Worker Thread/Process**: Packet capture and ML inference execute on an isolated daemon process/thread.
  * **Message Passing**: Classification alerts are pushed to a thread-safe `asyncio.Queue`.
  * **Non-blocking Dispatch**: The main FastAPI event loop continuously polls this queue asynchronously, instantly dispatching results via WebSockets.

### 1.6 Real-Time Telemetry & React Frontend
* **Protocol**: Persistent, bidirectional WebSockets to minimize connection handshake overhead.
* **Backpressure Mitigation**: During a massive volumetric attack, the backend will produce thousands of alerts per second. Pushing all raw updates will lock the browser DOM and crash the tab. We implement a **coalescing/bounded queue**:
  * The frontend client has a bounded UI update queue.
  * If the incoming alert rate exceeds a set threshold, the backend throttles individual alert lines and transmits aggregated telemetry summaries (e.g., DoS attack active: 5,000 alerts/sec, affected hosts: X, Y) to protect DOM performance.

### 1.7 Containerization & Deployment Security
* **Overcoming Docker Isolation**: By default, Docker containers run in a bridged network namespace and cannot inspect raw packets passing through the host interface. We bypass this by utilizing `network_mode: host` to bind the container's network stack directly to the host.
* **Zero-Trust Capability Management**: To avoid the security vulnerability of `--privileged` containers, we drop all capabilities (`cap_drop: ALL`) and inject only the precise privileges needed for socket capture: `cap_add: [NET_RAW, NET_ADMIN]`.
* **Production Serving**: Placed behind Gunicorn overseeing a pool of Uvicorn workers for process management and automatic worker restarts on memory faults. Backed by Nginx for SSL termination and WebSocket protocol upgrades. The Gunicorn timeout is configured to `0` to prevent WebSocket connections from being closed.

---

## 2. Software Requirements Specification (SRS)

### 2.1 Functional Requirements
1. **Continuous Packet Ingestion**: Capture high-volume traffic on designated host interfaces without packet loss.
2. **Real-time Flow Extraction**: Dynamically aggregate packet headers into 5-tuple bidirectional flow representations using NFStream (or simulated replayer).
3. **Imbalance Mitigation**: Apply SMOTE to training sets to balance minority class representations (attacks) and prevent classifier bias.
4. **Two-Stage ML Inference**: Run flow vectors through a fast anomaly filter (Isolation Forest) before committing CPU cycles to multi-class prediction (XGBoost).
5. **Decoupled Backend Execution**: Execute ML inference in a dedicated background worker to ensure web dashboard interactions remain responsive.
6. **Active WebSocket Session Management**: Manage concurrent client socket connections with heartbeat ping/pong signals to prune dead links.

### 2.2 Non-Functional Requirements
1. **Sub-Millisecond Inference Latency**: Keep prediction execution time under 1 ms per flow feature vector.
2. **Reliable Metrics (F1 > 0.95)**: Maintain high Precision/Recall balances on target attack categories.
3. **DOM Stability Under Load**: Automatically coalesce real-time UI logs if the throughput exceeds 100 alerts/second.
4. **Zero-Trust Security**: Ensure no Docker containers run with root access or arbitrary privileges on host systems.

---

## 3. Technology Stack Summary

| Project Stage | Technology Selected | Operational Purpose |
| :--- | :--- | :--- |
| **Flow Extraction** | `NFStream` (C-based) | GIL bypass; aggregates raw network packets into flow statistics at the kernel level. |
| **Anomaly Filter** | `Isolation Forest` | Unsupervised random binary tree partitioning for rapid outlier extraction. |
| **Threat Classifier**| `XGBoost` & `Random Forest` | Supervised multi-class ensemble trees to categorize threat classes. |
| **API Backend** | `FastAPI` & `Pydantic` | Async event-driven ASGI server validating JSON schemas. |
| **Live Telemetry** | `WebSockets` & `asyncio` | High-frequency, bidirectional JSON streaming with minimal header overhead. |
| **Process Manager** | `Gunicorn` + `Uvicorn` | Process manager with worker recovery and zero-timeout persistence. |
| **Proxy / TLS** | `Nginx` | Outer boundary protection, SSL termination, and WebSocket connection upgrade routing. |
| **Containerization**| `Docker & Compose` | Host networking configuration with stripped permissions (`NET_RAW`, `NET_ADMIN`). |
