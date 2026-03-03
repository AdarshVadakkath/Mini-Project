import time
import subprocess
import json
import os
from pyfiglet import Figlet

# ===== CONFIG =====
SCAN_INTERVAL = 5  # must match log_parser TIME_WINDOW

# ===== COLORS =====
RED = "\033[91m"
GREEN = "\033[92m"
RESET = "\033[0m"

# ===== ASCII BANNERS =====
def show_start_banner():
    os.system("clear")
    f = Figlet(font='slant')
    print(GREEN)
    print(f.renderText('HIDS Monitor'))
    print("Host-Based Intrusion Detection System")
    print("Real-Time Ransomware Detection Engine")
    print(RESET)


def show_ransomware_alert():
    os.system("clear")
    f = Figlet(font='big')
    print(RED)
    print(f.renderText('RANSOMWARE'))
    print(f.renderText('DETECTED'))
    print("⚠ CRITICAL THREAT IDENTIFIED ⚠")
    print(RESET)

    # Terminal beep sound
    print('\a')

    # Linux desktop sound (if available)
    os.system('paplay /usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga 2>/dev/null')


# ===== MAIN LOOP =====
def monitor():
    show_start_banner()

    system_secure_displayed = False

    while True:
        result = subprocess.run(
            ["python3", "log_parser.py"],
            capture_output=True,
            text=True
        )

        try:
            # Extract only the JSON part
            if "Detection Result:" in result.stdout:
                json_part = result.stdout.split("Detection Result:")[-1]
                output = json.loads(json_part)

                if output["prediction"] == 1:
                    show_ransomware_alert()

                    with open("alerts.log", "a") as f:
                        f.write(json.dumps(output) + "\n")

                    system_secure_displayed = False  # reset state

                else:
                    if not system_secure_displayed:
                        print(GREEN + "\n✔ SYSTEM SECURE - Monitoring Active...\n" + RESET)
                        system_secure_displayed = True

        except:
            pass

        time.sleep(SCAN_INTERVAL)


if __name__ == "__main__":
    monitor()