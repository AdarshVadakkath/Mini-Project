"""
Hybrid Dataset Generator for HIDS
----------------------------------
Combines:
1. ADFA-LD inspired realistic syscall distributions (academic benchmark)
2. Simulated insider attack scenarios (project novelty)

The key improvement over v1: realistic overlap between normal/attack
classes so the model learns actual patterns, not just thresholds.
"""

import pandas as pd
import numpy as np

np.random.seed(42)

data = []

# ─────────────────────────────────────────────
# PART 1: ADFA-LD Inspired Distributions
# Based on published statistics from the ADFA-LD dataset
# (Creech & Hu, 2013) — Linux syscall traces
# Normal: low-variance, moderate counts
# Attack: high-variance, elevated specific syscalls
# ─────────────────────────────────────────────

# ADFA-LD Normal behavior (350 samples)
# With SCOPED audit rules (path-based only), normal activity
# generates LOW counts — only sensitive path accesses are logged
for _ in range(350):
    open_c  = int(np.random.normal(3, 2))    # few sensitive file opens
    read_c  = int(np.random.normal(5, 3))    # few reads
    write_c = int(np.random.normal(2, 1))    # minimal writes
    exec_c  = int(np.random.normal(2, 1))    # few root executions
    del_c   = int(np.random.normal(0, 1))
    chm_c   = int(np.random.normal(0, 1))
    priv    = 0                               # normal user, no privilege abuse
    bulk    = 0
    data.append([
        max(0, open_c), max(0, read_c), max(0, write_c),
        max(0, exec_c), max(0, del_c),  max(0, chm_c),
        priv, bulk, 0
    ])

# ADFA-LD Attack behavior (350 samples)
# Mimics: hydra brute-force, adduser exploit, Java meterpreter, webshell
for _ in range(350):
    # Attack type selector
    attack_type = np.random.choice(['bruteforce', 'adduser', 'meterpreter', 'webshell'])

    if attack_type == 'bruteforce':
        open_c  = int(np.random.normal(35, 12))
        read_c  = int(np.random.normal(80, 25))
        write_c = int(np.random.normal(12, 5))
        exec_c  = int(np.random.normal(25, 8))   # high — repeated login attempts
        del_c   = int(np.random.normal(2, 2))
        chm_c   = int(np.random.normal(1, 1))
        priv    = 1
        bulk    = 0

    elif attack_type == 'adduser':
        open_c  = int(np.random.normal(50, 15))
        read_c  = int(np.random.normal(60, 20))
        write_c = int(np.random.normal(40, 10))  # high — writing /etc/passwd
        exec_c  = int(np.random.normal(15, 5))
        del_c   = int(np.random.normal(3, 2))
        chm_c   = int(np.random.normal(8, 3))    # high — chmod on sensitive files
        priv    = 1
        bulk    = 0

    elif attack_type == 'meterpreter':
        open_c  = int(np.random.normal(90, 30))  # high — scanning filesystem
        read_c  = int(np.random.normal(200, 50)) # very high — data reconnaissance
        write_c = int(np.random.normal(30, 10))
        exec_c  = int(np.random.normal(20, 8))
        del_c   = int(np.random.normal(5, 3))
        chm_c   = int(np.random.normal(3, 2))
        priv    = 1
        bulk    = 1

    else:  # webshell
        open_c  = int(np.random.normal(40, 12))
        read_c  = int(np.random.normal(70, 20))
        write_c = int(np.random.normal(55, 15))  # high — writing shell files
        exec_c  = int(np.random.normal(30, 10))  # high — executing shell commands
        del_c   = int(np.random.normal(8, 4))
        chm_c   = int(np.random.normal(5, 2))
        priv    = np.random.choice([0, 1])
        bulk    = 0

    data.append([
        max(0, open_c), max(0, read_c), max(0, write_c),
        max(0, exec_c), max(0, del_c),  max(0, chm_c),
        priv, bulk, 1
    ])

# ─────────────────────────────────────────────
# PART 2: Custom Insider Attack Scenarios
# Our project novelty — behaviors not in ADFA-LD
# ─────────────────────────────────────────────

# Insider Scenario 1: Sensitive file reconnaissance
# Attacker reads /etc/passwd, /etc/shadow, /home directories
for _ in range(50):
    data.append([
        max(0, int(np.random.normal(80, 20))),   # opens many files
        max(0, int(np.random.normal(300, 60))),  # reads intensively
        max(0, int(np.random.normal(5, 3))),     # barely writes
        max(0, int(np.random.normal(3, 2))),
        max(0, int(np.random.normal(0, 1))),
        max(0, int(np.random.normal(1, 1))),
        1,  # uses elevated privileges
        0,
        1   # label: attack
    ])

# Insider Scenario 2: Data exfiltration (bulk copy + compress)
for _ in range(50):
    data.append([
        max(0, int(np.random.normal(200, 40))),  # very high opens
        max(0, int(np.random.normal(500, 80))),  # very high reads
        max(0, int(np.random.normal(200, 40))),  # high writes (copy)
        max(0, int(np.random.normal(8, 3))),
        max(0, int(np.random.normal(2, 2))),
        max(0, int(np.random.normal(1, 1))),
        0,  # no privilege needed — just abusing access
        1,  # bulk operation flag
        1
    ])

# Insider Scenario 3: Privilege escalation + cleanup
for _ in range(50):
    data.append([
        max(0, int(np.random.normal(30, 10))),
        max(0, int(np.random.normal(40, 15))),
        max(0, int(np.random.normal(25, 8))),
        max(0, int(np.random.normal(20, 6))),    # many execs (sudo, su, scripts)
        max(0, int(np.random.normal(15, 5))),    # deleting logs
        max(0, int(np.random.normal(10, 4))),    # chmod on sensitive dirs
        1,
        0,
        1
    ])

# Normal Scenario: System admin doing legit maintenance
# (important — model should not flag admins doing their job)
for _ in range(50):
    data.append([
        max(0, int(np.random.normal(35, 10))),
        max(0, int(np.random.normal(55, 15))),
        max(0, int(np.random.normal(30, 10))),
        max(0, int(np.random.normal(8, 3))),
        max(0, int(np.random.normal(3, 2))),
        max(0, int(np.random.normal(4, 2))),    # some chmod is normal for admin
        1,  # admin uses privilege
        0,
        0   # label: NORMAL (admin is legit)
    ])

# Normal Scenario: Developer compiling and running code
for _ in range(50):
    data.append([
        max(0, int(np.random.normal(28, 8))),
        max(0, int(np.random.normal(60, 20))),
        max(0, int(np.random.normal(20, 7))),
        max(0, int(np.random.normal(12, 4))),   # higher exec (build tools)
        max(0, int(np.random.normal(2, 1))),
        max(0, int(np.random.normal(1, 1))),
        0,
        0,
        0
    ])

# ─────────────────────────────────────────────
# Save Dataset
# ─────────────────────────────────────────────

columns = [
    "open_count", "read_count", "write_count", "exec_count",
    "delete_count", "chmod_count", "privilege_used", "bulk_operation", "label"
]

df = pd.DataFrame(data, columns=columns)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle

# Print dataset summary
total = len(df)
normal = len(df[df['label'] == 0])
attack = len(df[df['label'] == 1])

print("=" * 50)
print("  Hybrid HIDS Dataset Generated")
print("=" * 50)
print(f"  Total samples  : {total}")
print(f"  Normal (0)     : {normal} ({100*normal//total}%)")
print(f"  Attack (1)     : {attack} ({100*attack//total}%)")
print(f"  Features       : {len(columns) - 1}")
print("=" * 50)
print("\n  Sources:")
print("  - ADFA-LD inspired distributions (700 samples)")
print("  - Custom insider attack scenarios (150 samples)")
print("  - Custom normal admin/dev scenarios (100 samples)")
print("\n  Saved to: dataset.csv")

df.to_csv("dataset.csv", index=False)
