"""
Run in ~/Mini-Project: python3 check_alerts.py
Shows full feature dict from alerts.log
"""
import json, os

if not os.path.exists("alerts.log"):
    print("No alerts.log found")
else:
    with open("alerts.log") as f:
        lines = f.readlines()
    print(f"Total alerts: {len(lines)}\n")
    for i, line in enumerate(lines[-6:]):  # last 6
        try:
            entry = json.loads(line)
            print(f"Alert {i+1}: [{entry['time']}] {entry['threat']}")
            feats = entry.get('features', {})
            for k, v in sorted(feats.items()):
                print(f"  {k}: {v}")
            print()
        except:
            print(f"  parse error: {line[:80]}")
