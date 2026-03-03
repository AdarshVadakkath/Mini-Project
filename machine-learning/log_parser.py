import subprocess
import json
import time
from predict import predict_intrusion

# Syscall mapping for x86_64
SYSCALL_MAP = {
    "2": "open_count",      # open
    "257": "open_count",    # openat
    "1": "write_count",     # write
    "87": "delete_count",   # unlink
    "90": "chmod_count",    # chmod
    "59": "exec_count",     # execve
}

# Store last processed timestamp
LAST_TIMESTAMP_FILE = "last_timestamp.txt"


def get_last_timestamp():
    try:
        with open(LAST_TIMESTAMP_FILE, "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def save_current_timestamp():
    current_time = time.strftime("%H:%M:%S")
    with open(LAST_TIMESTAMP_FILE, "w") as f:
        f.write(current_time)
    return current_time


def get_recent_audit_logs():
    last_ts = get_last_timestamp()

    if last_ts:
        cmd = ["sudo", "ausearch", "-k", "ransomware_monitor", "-ts", last_ts]
    else:
        cmd = ["sudo", "ausearch", "-k", "ransomware_monitor", "-ts", "recent"]

    result = subprocess.run(cmd, capture_output=True, text=True)

    save_current_timestamp()

    return result.stdout


def extract_features(log_data):
    features = {
        "open_count": 0,
        "read_count": 0,
        "write_count": 0,
        "exec_count": 0,
        "delete_count": 0,
        "chmod_count": 0,
        "privilege_used": 0,
        "bulk_operation": 0
    }

    for line in log_data.split("\n"):
        if "type=SYSCALL" in line and "syscall=" in line:
            parts = line.split()

            for part in parts:
                if part.startswith("syscall="):
                    syscall_number = part.split("=")[1]
                    if syscall_number in SYSCALL_MAP:
                        feature_name = SYSCALL_MAP[syscall_number]
                        features[feature_name] += 1

                if part.startswith("euid="):
                    if part.split("=")[1] == "0":
                        features["privilege_used"] = 1

    if features["open_count"] > 100:
        features["bulk_operation"] = 1

    return features


if __name__ == "__main__":
    logs = get_recent_audit_logs()
    features = extract_features(logs)

    result, confidence = predict_intrusion(features)

    response = {
        "prediction": int(result),
        "confidence": float(confidence) if confidence else 0.0
    }

    # VERY IMPORTANT: Only JSON output (for monitor)
    print(json.dumps(response))