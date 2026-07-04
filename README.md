
# NetGuard IDS: Real-Time ML Network Intrusion Detection System

NetGuard IDS is a proactive, behavioral-based network intrusion detection system designed to analyze network flow characteristics in real-time. By focusing on network flow metadata (temporal patterns, volume statistics) rather than individual packet payloads, it bypasses the computational overhead of legacy deep-packet inspection (DPI) systems and scales seamlessly on encrypted TLS traffic.

---

## 1. System Architecture & Components

```mermaid
graph TD
    A[Physical Network Interface] -->|Raw Packets| B(NFStream / Scapy Aggregator)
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

### 1.1 Core Objectives
* **Behavioral Analysis**: Rather than looking for specific signature matches, NetGuard detects variations in connection behavior (Source/Dest IP, Port, Protocol, TCP flags, packet counts, bytes per second, inter-arrival times).
* **Multi-Platform Support**: Preserves native kernel-level **NFStream** capture on production Linux environments while falling back to a **Scapy** live packet sniffer on macOS and local development workstations.
* **Low Latency & High Scale**: Leverages low-level C-vectorized batch inference through scikit-learn and XGBoost to complete predictions in microseconds.

---

## 2. Getting Started & Installation

### 2.1 Prerequisites
- **Python 3.10+** (with `pip` and virtual environment support)
- **Node.js 18+** and `npm`
- **libpcap** (required for live network capture via Scapy or NFStream)
  - On macOS: Installed automatically via Xcode command-line tools or `brew install libpcap`
  - On Linux: `sudo apt-get install libpcap-dev`

### 2.2 Repository Setup
```bash
# Clone the repository
git clone https://github.com/vibhupreetham/REAL-TIME-NET-IDS.git
cd REAL-TIME-NET-IDS

# Setup virtual environment for backend
python3 -m venv backend/.venv
source backend/.venv/bin/activate

# Install backend dependencies
pip install -r backend/requirements.txt
```

For the frontend:
```bash
# Install frontend dependencies
cd frontend
npm install
cd ..
```

---

## 3. In-Depth Usage & CLI Reference

### 3.1 Training the ML Pipeline (`train_pipeline.py`)
This script trains the two-stage hybrid model (Isolation Forest + XGBoost/RandomForest) using the benchmark **CIC-IDS2017** dataset. It implements a strict 80/20 train/test split to prevent data leakage and outputs the trained models into `backend/app/models/`.

```bash
# Command structure
python -m backend.app.train_pipeline --data <path_to_dataset> --samples <max_samples>
```

**Parameters**:
- `--data`: (Required) Path to a directory containing the CIC-IDS2017 CSV files or a single CSV file.
- `--samples`: (Optional) Limit the total number of loaded rows for RAM/CPU efficiency (e.g. `100000`). Pass `0` to train on the complete 2.83M row dataset.

**Example**:
```bash
# Train on a subset of 500,000 samples for local development
python -m backend.app.train_pipeline --data data/ --samples 500000
```

---

### 3.2 Evaluating the Pipeline (`evaluate_pipeline.py`)
Evaluates pre-trained models on a test CSV file or directory, generating a classification report (Precision, Recall, F1-Score) and a confusion matrix.

```bash
# Command structure
python -m backend.app.evaluate_pipeline --data <path_to_dataset> --samples <max_samples>
```

**Example**:
```bash
python -m backend.app.evaluate_pipeline --data data/ --samples 100000
```

---

### 3.3 Running Unit Tests
Unit tests verify the flow capture engine metadata structures, the model files loading, and the prediction flow.

```bash
# From the project root directory
PYTHONPATH=. backend/.venv/bin/pytest backend/tests/
```

---

## 4. Running the Application

### 4.1 Launching the Backend Server
The FastAPI server manages the background ingestion worker, processes flows, and streams predictions over WebSockets.

```bash
# From the project root, activate venv
source backend/.venv/bin/activate

# Start the server (Requires sudo for live packet interface sniffing)
sudo PYTHONPATH=. backend/.venv/bin/python backend/app/main.py
```

> [!NOTE]
> If you start the backend server and no pre-trained model files are found in `backend/app/models/`, the backend will automatically trigger training on the `data/` folder directory on startup.

#### Capture Ingestion Modes:
The backend automatically decides which capture driver to use based on the environment:
1. **NFStream** (Linux live mode)
2. **Scapy** (macOS live fallback)
3. **Simulation Mode** (defaults if both libraries are missing or `simulation_mode=True` is passed to the engine. Generates realistic benign, DoS, Portscan, and Brute Force flows to test the web client).

---

### 4.2 Launching the Frontend Console
```bash
cd frontend
npm run dev
# Open http://localhost:5173/ in your browser
```

---

## 5. Web Console Architecture & UI Features

The React console is structured into modular components located in `frontend/src/`:
* **`Sidebar.jsx`**: Collapsible left navigation bar hosting the Dashboard, Threat Map, Incident Logs, and Configuration screens.
* **`ParticleBackground.jsx`**: A lightweight Canvas-based background system that renders slow-drifting, connected node grids to emulate a SOC console.
* **`StatCard.jsx`**: Displays telemetry cards equipped with count-up animations and live SVG sparklines showing flow frequency.
* **`ThroughputChart.jsx`**: A real-time Area Chart tracking flow ingest rates vs. anomalies per second.
* **`ThreatGauge.jsx`**: An SVG radial arc threat gauge. Glows red as threats increase relative to total traffic volume.
* **`WorldMap.jsx`**: An SVG world map displaying attack source and destination nodes connected by animated dotted attack arcs.
* **`IncidentLog.jsx`**: A table displaying live threats. Click any row to expand a detailed panel showing the metadata, feature vector values, and a conic anomaly score meter.

---

## 6. Docker Containerization & Deployment

To run the entire application via Docker Compose:

1. **Build and start the stack**:
   ```bash
   docker-compose up --build -d
   ```
2. **Access the console**:
   - Web Console: `http://localhost/` (port 80)
   - API Backend: `http://localhost:8000/`

> [!IMPORTANT]
> When running the backend in Docker for live interface sniffing, the container requires direct access to the host's network interfaces. The container runs with `network_mode: host` and specifies `cap_add: [NET_RAW, NET_ADMIN]` instead of using highly privileged access.
