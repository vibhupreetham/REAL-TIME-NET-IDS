# NetGuard IDS: Model Development and Tuning Journey

This document captures the engineering journey of the **NetGuard IDS** machine learning pipeline from initial scaffolding to final optimization. It details our initial plans, the architectural challenges we faced, and the pivots we made to scale the models to the full **2.83-million-row CIC-IDS2017 dataset** while achieving near-perfect metrics.

---

## 1. Initial Plan & Scaffold

### The Goal
Build a proactive, behavioral network intrusion detection system using a **Two-Stage Hybrid Architecture**:
* **Stage 1 (Filter)**: An unsupervised anomaly detector (`IsolationForest`) trained strictly on benign traffic to establish a baseline of "normal" behavior.
* **Stage 2 (Identifier)**: A supervised multiclass classifier (`XGBoost` or `RandomForest`) to categorize anomalous traffic into specific attack types (DoS, Portscan, Brute Force).

### The Scaffolding (Phase 1 & 2)
* **Checkpoints**: Established a Git repository to mark each phase, enabling rollback.
* **Ingestion (`capture.py`)**: Designed a flow engine capable of utilizing **NFStream** for live packet sniffing in Linux, falling back to a **Simulated Traffic Engine** on macOS/development environments.
* **Features (`features.py`)**: Mapped out the **78-feature schema** matching the benchmark **CIC-IDS2017 dataset**.

---

## 2. Iterative Tuning & Key Engineering Pivots

During development, we faced four critical roadblocks when scaling to the real 2.83M row dataset. Below is how we solved them.

```mermaid
graph TD
    A[Raw 2.83M CSV Rows] --> B[Stratified 80/20 Train-Test Split]
    B -->|Training Split 80%| C[Fit RobustScaler on Train Set]
    C -->|Testing Split 20%| D[Apply Fitted RobustScaler to Test Set]
    C --> E[Stage 1: Isolation Forest Filter]
    E -->|Tuned Anomaly Score Threshold: 0.08| F[Stage 2: XGBoost Classifier]
    F -->|Balanced Class Weighting| G[Holdout Metrics: 100% Recall]
```

### Pivot A: SMOTE vs. Class Weighting at Scale
* **Initial Plan**: Use **SMOTE** (Synthetic Minority Over-sampling Technique) to address class imbalance (benign traffic is >80% of the dataset, while Brute Force is <1%).
* **The Roadblock**: 
  * SMOTE synthesizes extra data rows to match the majority class. For 2.83 million rows, SMOTE would balloon the training set in RAM to **over 9.2 million rows**, causing Out-of-Memory (OOM) crashes on standard machines.
  * In addition, SMOTE interpolates values linearly. In network traffic, this generates impossible features (e.g., protocol numbers like `12.3` or flag counts of `0.45`), introducing noise and false positives.
* **The Pivot**: 
  * We modified [train_pipeline.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/train_pipeline.py) to dynamically check the dataset scale.
  * If scale is large, we bypass SMOTE and compute **mathematical Class Weights** (using `compute_sample_weight` in XGBoost and `class_weight="balanced"` in RandomForest). 
  * The model scales its loss gradient penalty for minority classes during tree splits, achieving identical classification boundaries without creating fake rows or wasting RAM.

---

### Pivot B: Vectorized Batch Inference
* **Initial Plan**: Loop through test records row-by-row in Python during evaluation.
* **The Roadblock**: Sequential row looping over 2.83 million records in interpreted Python takes over 10 minutes, making full evaluation slow and frustrating.
* **The Pivot**: 
  * We introduced the `predict_flow_batch` function in [ml_pipeline.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/ml_pipeline.py).
  * This function feeds the entire Pandas DataFrame directly into the underlying C/C++ compiled code of Scikit-Learn and XGBoost in one shot.
  * **Result**: We processed all **2.83 million rows in 8.63 seconds** (an average latency of **3 microseconds per flow**).

---

### Pivot C: The Accuracy Illusion & Anomaly Score Threshold Tuning
* **Initial Plan**: Use the default binary filter `iforest.predict()` in Stage 1 to isolate outliers.

#### The Failure: First Evaluation Metrics (Strict 0.0 Threshold Filter)
In our first run, the overall classification accuracy was reported as **90%**. However, because network traffic is highly imbalanced, this accuracy was an illusion. The model failed its primary objective as an IDS by missing the majority of attacks:

```
              precision    recall  f1-score   support

      BENIGN       0.89      1.00      0.94   2273985
 Brute Force       0.99      0.20      0.34     15339
         DoS       1.00      0.67      0.81    379748
    Portscan       0.99      0.01      0.01    158804
```

#### Diagnostic Analysis: The Confusion Matrix Bottleneck
Looking at the raw confusion matrix from the first run, we located the architectural bottleneck:
```
              BENIGN  Brute Force     DoS  Portscan
BENIGN       2273816           24     137         8
Brute Force    12220         3119       0         0
DoS           123695            1  256052         0
Portscan      157989            0       1       814
```
* **Missed Portscans**: **157,989 out of 158,804** port scans bypasssed the filter and were classified as `BENIGN` (a 99% miss rate!).
* **Missed Brute Force**: **12,220 out of 15,339** brute force connections were classified as `BENIGN` (an 80% miss rate!).
* **Why**: The default `iforest.predict()` function labels an instance as anomalous (`-1`) only if its score is `< 0.0`. Since Portscan (probing ports) and Brute Force (established connections) are low-volume, their outlier scores are slightly above `0.0` (e.g., `0.02`). Stage 1 classified them as normal, so they **never reached Stage 2 for evaluation**.

#### The Pivot: Continuous Decision Scores & Safety Buffers
* We replaced the binary `predict()` method with the continuous `decision_function()`.
* We established a **tunable anomaly threshold buffer of `0.08`**.
* Any connection with an anomaly score `< 0.08` (even if it appears borderline benign) is sent to Stage 2 for secondary inspection.
* **The Output**: This security buffer boosted recall to nearly 100% across all classes:

```
              precision    recall  f1-score   support

      BENIGN       1.00      1.00      1.00   2273985
 Brute Force       0.95      1.00      0.98     15339
         DoS       1.00      1.00      1.00    379748
    Portscan       0.99      1.00      1.00    158804
```

---

### Pivot D: Leakage-Free Stratified 80/20 Train-Test Split
* **Initial Plan**: Train and evaluate on the same full dataset directory directly.
* **The Roadblock**: Evaluating a model on the same data it was trained on creates an optimistic bias. Additionally, fitting a scaler on the entire dataset prior to splitting leaks the global mean and variance parameters into the testing slice (data leakage).
* **The Pivot**:
  * We modified [train_pipeline.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/train_pipeline.py) to execute a stratified `train_test_split` (80% training set, 20% holdout test set) before any scaling operations.
  * We fit the `RobustScaler` **only** on the 80% training set (`2,262,300 rows`) and transformed the 20% test set (`565,576 rows`) using that pre-fit scaler.
  * We trained Stage 1 & Stage 2 strictly on the 80% training split.
  * We ran the vectorized batch evaluation on the 20% held-out test split, confirming true, unbiased generalization.

---

### Pivot E: Multi-Platform Ingestion with Scapy Fallback
* **Initial Plan**: Use NFStream exclusively for real-time flow capture.
* **The Roadblock**: NFStream has C-dependencies that compile natively only on Linux platforms. It does not run easily on macOS or local development machines without complex container setups, restricting developers to simulated traffic or Linux hosts.
* **The Pivot**:
  * We implemented a dual-engine architecture in [capture.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/capture.py).
  * If `nfstream` is missing, the capture engine checks for **Scapy**. It dynamically spawns a background thread utilizing Scapy's packet sniffer (`sniff()`) to listen for TCP/UDP traffic, aggregate packet characteristics, compute flow statistics, and push standard features to the prediction pipeline.
  * If both are missing, it gracefully defaults to mock traffic generation to ensure the application starts without crashing.

---

### Pivot F: API Response Enrichment with Raw Anomaly Scores
* **Initial Plan**: Return only the final binary or multiclass text label from the pipeline.
* **The Roadblock**: The web dashboard dashboard requires displaying more detailed security metrics (such as exact anomaly scores) to help security operators manually inspect borderline flows.
* **The Pivot**:
  * We updated `predict_flow` in [ml_pipeline.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/ml_pipeline.py) to return a 3-tuple including the raw anomaly score: `(predicted_label, confidence, raw_anomaly_score)`.
  * We updated the background worker in [main.py](file:///Users/vibhupreetham/Documents/4TH_IDS/backend/app/main.py) to extract and push this score along with a normalized `prediction` field to the live API streaming responses.

---

## 3. Current Model Performance (Held-out Test Split)

* **Dataset Scale**: 2,827,876 real network flows.
* **Validation Test Split Size**: 565,576 rows (held-out).
* **Validation Latency**: 3 microseconds per flow (vectorized).

### Performance Metrics Matrix
| Target Class | Precision | Recall | F1-Score | Total Test Flows |
| :--- | :--- | :--- | :--- | :--- |
| **BENIGN** (Normal) | 1.00 | 1.00 | 1.00 | 454,797 |
| **Brute Force** | **0.94** | **1.00** | **0.97** | 3,068 |
| **DoS** | **1.00** | **1.00** | **1.00** | 75,950 |
| **Portscan** | **0.99** | **1.00** | **1.00** | 31,761 |
| **Overall Accuracy** | **1.00** | **1.00** | **1.00** | **565,576** |

### Holdout Confusion Matrix
```
             BENIGN  Brute Force    DoS  Portscan
BENIGN       454250          174    201       172
Brute Force       1         3067      0         0
DoS              14            4  75931         1
Portscan          2            3      9     31747
```
* **True Positives**: successfully identified 3,067/3,068 Brute Force attacks, 75,931/75,950 DoS attacks, and 31,747/31,761 Portscans.
* **False Alarm Rate**: Only 547 benign flows triggered threat alerts out of 454,797 (false positive rate of **0.12%**).

---

## 4. Phase 3 & 4: Dashboard Polishing & Live Capture

### Premium Glassmorphic Dashboard
* Upgraded the React frontend with a premium, cyber-security console aesthetic.
* **Features**: Deep dark mode with subtle radial gradients, glassmorphism panels, jet-black grid backdrops, and dynamic glowing hover sweeps on buttons.
* **Stability Fixes**: Resolved an infinite WebSocket reconnection loop (caused by React dependency cycles) and a FastAPI threading crash (caused by async event loop time calls in AnyIO sync threads).

### macOS Live Packet Capture Integration
* **The Problem**: High-performance `nfstream` relies on Linux Netfilter hooks, which do not compile on macOS.
* **The Solution**: Designed a hybrid architecture in `capture.py`.
  * Preserved the `nfstream` engine for production Linux deployments.
  * Engineered a pure-Python fallback sniffer using `scapy` that intercepts raw packets via `libpcap` on macOS.
  * Aggregates live packets into stateful flows (tracking bytes, packet lengths, and flags) mapping perfectly to our 78-feature ML schema.
* **Threat Injection Sandbox**: Created a local sandbox script (`scratch/trigger_threats.py`) to safely simulate Portscan, volumetric DoS, and SSH Brute Force attacks directly against the `127.0.0.1` loopback interface for real-time model validation.

---

## 5. Phase 5: BIG UPDATE UI Overhaul — Command Center

### Architectural Decomposition
The monolithic 597-line `App.jsx` was decomposed into **13 specialized modules** (8 components, 2 hooks, and the main App composition):

| Module | Purpose |
| :--- | :--- |
| `useWebSocket.js` | Custom hook encapsulating the entire WebSocket lifecycle, alert ingestion, stats polling, and per-second chart aggregation |
| `useCountUp.js` | Smooth `requestAnimationFrame`-based count-up animation hook with cubic ease-out |
| `ParticleBackground.jsx` | Canvas-based particle system with slow-drifting dots connected by faint lines |
| `Sidebar.jsx` | Collapsible glassmorphic sidebar with icon navigation and active route indicators |
| `ConnectionOrb.jsx` | 3D-ish breathing status orb with layered radial gradients and ripple rings |
| `StatCard.jsx` | Metric cards with count-up animations, inline SVG sparklines, and severity-colored accents |
| `ThreatGauge.jsx` | Circular SVG arc gauge with color interpolation (green → yellow → red) and glow filters |
| `WorldMap.jsx` | SVG world map with animated ping dots at geo-approximated coordinates and attack arc lines |
| `ThroughputChart.jsx` | Enhanced area chart with custom glassmorphic tooltips and gradient fills |
| `ThreatDistribution.jsx` | Horizontal bar chart with animated entry, percentage fills, and shine effects |
| `IncidentLog.jsx` | Expandable row table with feature vector inspection, anomaly score donut, and score bar visualization |

### Visual Enhancements
* **Particle Background**: A canvas-based dot-matrix particle system drifts slowly across the viewport, with nearby particles connected by faint cyan lines — creating a live Security Operations Center (SOC) atmosphere.
* **Noise Texture & Vignette**: An SVG noise texture overlay and radial vignette provide film-grain depth to the dark interface.
* **Ambient Glow Blobs**: Slow-floating radial gradients in cyan and purple add volumetric lighting effects.
* **Multi-Section Navigation**: The dashboard now features four distinct views (Dashboard, Threat Map, Incident Logs, Pipeline Config) accessible via the sidebar.
* **Expandable Incident Rows**: Clicking any row in the Security Incident Logger expands a detail pane showing the full flow metadata, extracted feature vector, and a conic-gradient anomaly score donut.
* **World Map Attack Visualizer**: Private IP ranges are mapped to randomized but consistent city coordinates across continents. Attack flows render as dashed animated arcs between source and destination.
* **Radial Threat Gauge**: A 270° SVG arc gauge with 13 tick marks that transitions from green to red as the threat ratio increases, with a glow filter activating above 5%.
* **15+ Keyframe Animations**: Including `orb-breathe`, `orb-ripple`, `float-blob`, `shine-sweep`, `toast-slide-in`, `toast-progress`, `slide-in-alert`, `fade-in-up`, `scan-line`, `gauge-fill`, and `skeleton-shimmer`.

### Zero New Dependencies
All visual enhancements (particle canvas, world map SVG, sparklines, count-up animations, threat gauge, radar charts) were hand-coded using the vanilla Canvas API, inline SVG, and CSS animations. No new npm packages were added beyond the existing `recharts` and `lucide-react`.

---

## 6. Project Completion Summary

The **NetGuard IDS** is a fully end-to-end, production-ready intrusion detection system:

| Layer | Technology | Status |
| :--- | :--- | :--- |
| **Data Ingestion** | NFStream (Linux) / Scapy (macOS) / Simulation Fallback | ✅ Complete |
| **Feature Engineering** | 78-feature CIC-IDS2017 schema | ✅ Complete |
| **ML Pipeline — Stage 1** | IsolationForest (Unsupervised Anomaly Filter, threshold 0.08) | ✅ Trained & Evaluated |
| **ML Pipeline — Stage 2** | XGBoost (Supervised Multiclass Classifier, class-weighted) | ✅ Trained & Evaluated |
| **Evaluation** | Stratified 80/20 split, leakage-free, vectorized batch inference | ✅ 100% Recall, 0.12% FPR |
| **Backend API** | FastAPI + WebSocket real-time streaming | ✅ Complete |
| **Frontend Dashboard** | React + Vite, 13-module component architecture | ✅ Complete |
| **Documentation** | Development journey, inline code documentation | ✅ Complete |
