"""
HIDS Main Entry Point
----------------------
Orchestrates the full pipeline.

Usage:
    python3 main.py setup     — Run initial setup check
    python3 main.py train     — Generate dataset and train models
    python3 main.py monitor   — Start real-time monitoring
    python3 main.py attack 1  — Run attack scenario 1
    python3 main.py attack all
    python3 main.py status    — Show model and system status
"""

import sys
import os
import subprocess

GREEN = "\033[92m"
RED   = "\033[91m"
CYAN  = "\033[96m"
YELLOW= "\033[93m"
BOLD  = "\033[1m"
DIM   = "\033[2m"
RESET = "\033[0m"

def print_banner():
    print(f"\n{CYAN}{BOLD}")
    print("  ██╗  ██╗██╗██████╗ ███████╗")
    print("  ██║  ██║██║██╔══██╗██╔════╝")
    print("  ███████║██║██║  ██║███████╗")
    print("  ██╔══██║██║██║  ██║╚════██║")
    print("  ██║  ██║██║██████╔╝███████║")
    print("  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝")
    print(f"  Host-Based Intrusion Detection System{RESET}")
    print(f"  {DIM}ML-Based — Group 1, CEV{RESET}\n")

def status():
    print_banner()
    print(f"  {CYAN}System Status{RESET}")
    print(f"  {'─'*35}")

    checks = {
        "dataset.csv":    "Training dataset",
        "model.pkl":      "Trained model",
        "model_rf.pkl":   "Random Forest model",
        "model_svm.pkl":  "SVM model",
        "scaler.pkl":     "Feature scaler",
        "model_type.txt": "Active model type",
    }

    for fname, label in checks.items():
        exists = os.path.exists(fname)
        icon   = f"{GREEN}✔{RESET}" if exists else f"{RED}✗{RESET}"
        note   = ""
        if fname == "model_type.txt" and exists:
            with open(fname) as f:
                note = f" ({f.read().strip().upper()})"
        print(f"  {icon}  {label:<25} {DIM}{fname}{note}{RESET}")

    # Check auditd
    result = subprocess.run(["systemctl", "is-active", "auditd"],
                            capture_output=True, text=True)
    auditd_ok = result.stdout.strip() == "active"
    icon = f"{GREEN}✔{RESET}" if auditd_ok else f"{RED}✗{RESET}"
    print(f"  {icon}  {'auditd service':<25} {DIM}systemd service{RESET}")
    print()

def run():
    if len(sys.argv) < 2:
        print_banner()
        print("  Usage:")
        print("    python3 main.py setup          Setup check")
        print("    python3 main.py train          Generate dataset + train")
        print("    python3 main.py monitor        Start real-time HIDS")
        print("    python3 main.py attack [1-5]   Run attack scenario")
        print("    python3 main.py attack all     Run all scenarios")
        print("    python3 main.py status         System status\n")
        return

    cmd = sys.argv[1].lower()

    if cmd == "status":
        status()

    elif cmd == "train":
        print(f"\n{YELLOW}[1/2] Generating hybrid dataset...{RESET}\n")
        subprocess.run(["python3", "generate_dataset.py"])
        print(f"\n{YELLOW}[2/2] Training models...{RESET}\n")
        subprocess.run(["python3", "train.py"])

    elif cmd == "monitor":
        subprocess.run(["python3", "monitor.py"])

    elif cmd == "attack":
        scenario = sys.argv[2] if len(sys.argv) > 2 else "all"
        subprocess.run(["python3", "simulate_attacks.py", scenario])

    elif cmd == "setup":
        print(f"\n{YELLOW}Run: sudo bash setup.sh{RESET}")
        print("This will install auditd and configure audit rules.\n")
        status()

    else:
        print(f"{RED}Unknown command: {cmd}{RESET}")

if __name__ == "__main__":
    run()
