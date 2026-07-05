import os
import json
import asyncio
import logging
import threading
import time
from pathlib import Path
from collections import deque
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import uvicorn

from backend.app.capture import FlowCaptureEngine
from backend.app.ml_pipeline import HybridMLPipeline
from backend.app.train_pipeline import train as train_models

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("netguard.main")

app = FastAPI(title="NetGuard IDS API", version="1.0.0")

# Enable CORS for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global instances
# Read the capture interface from env var, with smart OS-based defaults
import platform
_default_iface = "en0" if platform.system() == "Darwin" else "eth0"
_capture_iface = os.environ.get("NETGUARD_INTERFACE", _default_iface)
capture_engine = FlowCaptureEngine(interface=_capture_iface, simulation_mode=False)
ml_pipeline = HybridMLPipeline()

# In-memory alert history ring-buffer (stores last 100 alerts)
alert_history = deque(maxlen=100)
system_stats = {
    "flows_processed": 0,
    "anomalies_detected": 0,
    "start_time": time.time(),
    "live_mode": not capture_engine.simulation_mode,
    "interface": capture_engine.interface or "Simulation"
}

# WebSocket connection manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"New WebSocket client connected. Total connections: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"WebSocket client disconnected. Remaining: {len(self.active_connections)}")

    async def broadcast(self, message: dict):
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
        
        for conn in dead_connections:
            self.disconnect(conn)

manager = ConnectionManager()

# Thread-safe queue for worker-to-ASGI thread communications
alert_queue = asyncio.Queue()

def run_capture_worker(loop: asyncio.AbstractEventLoop):
    """
    Executes in a separate thread.
    Continuously captures flow metrics and evaluates them using the ML pipeline.
    Results are pushed to the FastAPI asyncio queue.
    """
    logger.info("Starting background capture worker thread...")
    try:
        for flow in capture_engine.start_capture():
            # Extract features for prediction
            features = flow["features"]
            meta = flow["meta"]
            
            # Predict
            label, confidence, score = ml_pipeline.predict_flow(features)
            
            # Record flow count
            system_stats["flows_processed"] += 1
            is_anomaly = label != "BENIGN"
            
            if is_anomaly:
                system_stats["anomalies_detected"] += 1
            
            # Construct flow record
            payload = {
                "timestamp": meta["timestamp"],
                "src_ip": meta["src_ip"],
                "dst_ip": meta["dst_ip"],
                "src_port": meta["src_port"],
                "dst_port": meta["dst_port"],
                "protocol": "TCP" if meta["protocol"] == 6 else "UDP" if meta["protocol"] == 17 else str(meta["protocol"]),
                "classification": label,
                "prediction": label,
                "confidence": confidence,
                "anomaly_score": score,
                "is_anomaly": is_anomaly,
                # Key stats for charts
                "duration": features.get("Flow Duration", 0.0),
                "fwd_packets": features.get("Total Fwd Packets", 0.0),
                "bwd_packets": features.get("Total Backward Packets", 0.0),
                "fwd_bytes": features.get("Total Length of Fwd Packets", 0.0),
                "bwd_bytes": features.get("Total Length of Bwd Packets", 0.0),
            }
            
            # Run coroutine inside FastAPI's event loop to put result in queue
            asyncio.run_coroutine_threadsafe(alert_queue.put(payload), loop)
            
    except Exception as e:
        logger.critical(f"Capture worker thread encountered a fatal error: {e}")

async def broadcast_worker():
    """
    Async loop reading from alert_queue and broadcasting to WebSockets.
    Saves anomaly records to alert_history.
    """
    logger.info("Starting async broadcast worker loop...")
    while True:
        try:
            payload = await alert_queue.get()
            
            # If anomalous, cache it in history
            if payload["is_anomaly"]:
                alert_history.append(payload)
                
            # Broadcast live update
            await manager.broadcast({
                "type": "FLOW_UPDATE",
                "data": payload
            })
            
            alert_queue.task_done()
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in broadcast worker: {e}")
            await asyncio.sleep(1)

@app.on_event("startup")
async def startup_event():
    system_stats["start_time"] = time.time()
    
    # Try loading existing models, otherwise train them first
    if not ml_pipeline.load_models():
        logger.info("No pre-trained models found. Retraining automatically on startup...")
        train_models()
        ml_pipeline.load_models()
        
    loop = asyncio.get_running_loop()
    
    # Launch background flow monitoring thread
    capture_thread = threading.Thread(
        target=run_capture_worker, 
        args=(loop,), 
        daemon=True,
        name="FlowCaptureWorker"
    )
    capture_thread.start()
    
    # Launch async broadcast loop
    asyncio.create_task(broadcast_worker())

@app.get("/api/status")
def get_status():
    """Returns system operational telemetry."""
    uptime = 0.0
    if system_stats["start_time"]:
        uptime = time.time() - system_stats["start_time"]
        
    return {
        "status": "online",
        "live_mode": system_stats["live_mode"],
        "interface": system_stats["interface"],
        "uptime_seconds": round(uptime, 2),
        "flows_processed": system_stats["flows_processed"],
        "anomalies_detected": system_stats["anomalies_detected"],
        "active_sessions": len(manager.active_connections)
    }

@app.get("/api/history")
def get_history():
    """Returns cached alert history for late-joining dashboards."""
    return list(alert_history)

def background_retrain():
    """Helper to retrain models and hot-reload."""
    try:
        logger.info("Background retrain task started.")
        train_models()
        ml_pipeline.load_models()
        logger.info("Background retrain task completed successfully and models reloaded.")
    except Exception as e:
        logger.error(f"Background retrain failed: {e}")

@app.post("/api/train")
def trigger_retrain(background_tasks: BackgroundTasks):
    """Triggers asynchronous model retraining & hot-reloading."""
    background_tasks.add_task(background_retrain)
    return {"message": "Model retraining initiated in the background."}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    
    # Immediately send historical alerts to populate dashboard
    if alert_history:
        await websocket.send_json({
            "type": "HISTORY",
            "data": list(alert_history)
        })
        
    try:
        while True:
            # Keep socket open. Listen for heartbeats
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket session error: {e}")
        manager.disconnect(websocket)

# ---------------------------------------------------------------------------
# Static File Serving (Production Mode)
# ---------------------------------------------------------------------------
# When the React frontend is built (`npm run build`), its output lands in
# `frontend/dist/`. If that directory exists, we mount it so FastAPI serves
# the dashboard directly — no separate web server needed.
# ---------------------------------------------------------------------------

# Resolve the project root (two levels up from this file)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
_STATIC_DIR = _PROJECT_ROOT / "frontend" / "dist"

if _STATIC_DIR.is_dir():
    # Serve static assets (JS, CSS, images) under /assets
    app.mount("/assets", StaticFiles(directory=str(_STATIC_DIR / "assets")), name="static-assets")

    # Catch-all: serve index.html for any non-API, non-WS route (SPA routing)
    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        """Serves the React SPA for any route not matched by API endpoints."""
        file_path = _STATIC_DIR / full_path
        if file_path.is_file():
            return FileResponse(str(file_path))
        return FileResponse(str(_STATIC_DIR / "index.html"))

    logger.info(f"Serving frontend static files from {_STATIC_DIR}")
else:
    logger.info("No frontend build found. Run 'cd frontend && npm run build' to enable static serving.")

if __name__ == "__main__":
    uvicorn.run("backend.app.main:app", host="0.0.0.0", port=8000, reload=False)
