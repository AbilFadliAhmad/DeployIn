import json, os, threading, time

_LOG_FILE = "/var/log/deployin/deploy.log"
_LOCK = threading.Lock()

def logger(deploy_id, app, stage, status, **fields):
    record = {
        "ts": time.time(),
        "level": "ERROR" if status == "failed" else "INFO",
        "deploy_id": deploy_id,
        "app": app,
        "stage": stage,
        "status": status,
        **fields,
    }
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with _LOCK:
        try:
            with open(_LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass