"""
Hybrid Dataset Generator for HIDS — Fixed v2
----------------------------------------------
Key fix: normal samples now include realistic write/exec/chmod counts,
because auditd rules now capture those syscalls. The old dataset had
write=0, exec=0, chmod=0 for all normal samples — meaning the model
never learned what normal write/exec activity looks like, so any
simulation that produced writes or execs was either missed or falsely
flagged.

Also fixed: bulk_operation is now computed from open_count > 20
to match log_parser.py's actual threshold logic.
"""

import pandas as pd
import numpy as np

np.random.seed(42)
data = []

# ─────────────────────────────────────────────
# PART 1: ADFA-LD Inspired Distributions
# Normal: realistic desktop/server activity including
#         writes and execs that auditd now captures
# ─────────────────────────────────────────────

# Normal system activity (350 samples)
for _ in range(350):
    open_c  = int(np.random.normal(8,  5))
    read_c  = int(np.random.normal(15, 10))
    write_c = int(np.random.normal(6,  4))   # ← was 0, now realistic
    exec_c  = int(np.random.normal(3,  2))   # ← was 0, now realistic
    del_c   = int(np.random.normal(1,  1))
    chm_c   = int(np.random.normal(0,  1))   # ← was 0, now realistic
    priv    = 0
    open_c  = max(0, open_c)
    bulk    = 1 if open_c > 20 else 0
    data.append([open_c, max(0,read_c), max(0,write_c), max(0,exec_c),
                 max(0,del_c), max(0,chm_c), priv, bulk, 0])

# Attack scenarios (350 samples)
for _ in range(350):
    attack_type = np.random.choice(['bruteforce','adduser','meterpreter','webshell'])

    if attack_type == 'bruteforce':
        open_c  = int(np.random.normal(35, 12))
        read_c  = int(np.random.normal(80, 25))
        write_c = int(np.random.normal(12, 5))
        exec_c  = int(np.random.normal(25, 8))
        del_c   = int(np.random.normal(2,  2))
        chm_c   = int(np.random.normal(1,  1))
        priv    = 1

    elif attack_type == 'adduser':
        open_c  = int(np.random.normal(50, 15))
        read_c  = int(np.random.normal(60, 20))
        write_c = int(np.random.normal(40, 10))
        exec_c  = int(np.random.normal(15, 5))
        del_c   = int(np.random.normal(3,  2))
        chm_c   = int(np.random.normal(8,  3))
        priv    = 1

    elif attack_type == 'meterpreter':
        open_c  = int(np.random.normal(90, 30))
        read_c  = int(np.random.normal(200,50))
        write_c = int(np.random.normal(30, 10))
        exec_c  = int(np.random.normal(20, 8))
        del_c   = int(np.random.normal(5,  3))
        chm_c   = int(np.random.normal(3,  2))
        priv    = 1

    else:  # webshell
        open_c  = int(np.random.normal(40, 12))
        read_c  = int(np.random.normal(70, 20))
        write_c = int(np.random.normal(55, 15))
        exec_c  = int(np.random.normal(30, 10))
        del_c   = int(np.random.normal(8,  4))
        chm_c   = int(np.random.normal(5,  2))
        priv    = int(np.random.choice([0, 1]))

    open_c = max(0, open_c)
    bulk   = 1 if open_c > 20 else 0
    data.append([open_c, max(0,read_c), max(0,write_c), max(0,exec_c),
                 max(0,del_c), max(0,chm_c), priv, bulk, 1])

# ─────────────────────────────────────────────
# PART 2: Custom Insider Attack Scenarios
# ─────────────────────────────────────────────

# Insider 1: Sensitive file reconnaissance
for _ in range(50):
    open_c = max(0, int(np.random.normal(80, 20)))
    data.append([open_c, max(0,int(np.random.normal(300,60))),
                 max(0,int(np.random.normal(5,3))),
                 max(0,int(np.random.normal(3,2))),
                 max(0,int(np.random.normal(0,1))),
                 max(0,int(np.random.normal(1,1))),
                 1, 1 if open_c>20 else 0, 1])

# Insider 2: Data exfiltration
for _ in range(50):
    open_c = max(0, int(np.random.normal(200, 40)))
    data.append([open_c, max(0,int(np.random.normal(500,80))),
                 max(0,int(np.random.normal(200,40))),
                 max(0,int(np.random.normal(8,3))),
                 max(0,int(np.random.normal(2,2))),
                 max(0,int(np.random.normal(1,1))),
                 0, 1 if open_c>20 else 0, 1])

# Insider 3: Privilege escalation + cleanup
for _ in range(50):
    open_c = max(0, int(np.random.normal(30, 10)))
    data.append([open_c, max(0,int(np.random.normal(40,15))),
                 max(0,int(np.random.normal(25,8))),
                 max(0,int(np.random.normal(20,6))),
                 max(0,int(np.random.normal(15,5))),
                 max(0,int(np.random.normal(10,4))),
                 1, 1 if open_c>20 else 0, 1])

# ─────────────────────────────────────────────
# Normal admin/dev scenarios — with realistic exec/write
# ─────────────────────────────────────────────

# System admin doing legit maintenance
for _ in range(50):
    open_c = max(0, int(np.random.normal(35, 10)))
    data.append([open_c, max(0,int(np.random.normal(55,15))),
                 max(0,int(np.random.normal(30,10))),
                 max(0,int(np.random.normal(8,3))),
                 max(0,int(np.random.normal(3,2))),
                 max(0,int(np.random.normal(4,2))),
                 1, 1 if open_c>20 else 0, 0])

# Developer compiling and running code
for _ in range(50):
    open_c = max(0, int(np.random.normal(28, 8)))
    data.append([open_c, max(0,int(np.random.normal(60,20))),
                 max(0,int(np.random.normal(20,7))),
                 max(0,int(np.random.normal(12,4))),
                 max(0,int(np.random.normal(2,1))),
                 max(0,int(np.random.normal(1,1))),
                 0, 1 if open_c>20 else 0, 0])

# ─────────────────────────────────────────────
# Save
# ─────────────────────────────────────────────
columns = ["open_count","read_count","write_count","exec_count",
           "delete_count","chmod_count","privilege_used","bulk_operation","label"]

df = pd.DataFrame(data, columns=columns)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

total  = len(df)
normal = len(df[df.label==0])
attack = len(df[df.label==1])

print("=" * 50)
print("  Hybrid HIDS Dataset Generated — Fixed v2")
print("=" * 50)
print(f"  Total samples : {total}")
print(f"  Normal (0)    : {normal} ({100*normal//total}%)")
print(f"  Attack (1)    : {attack} ({100*attack//total}%)")
print(f"  Features      : {len(columns)-1}")
print()
print("  bulk_operation distribution:")
print(f"    Normal    bulk=1 : {df[(df.label==0)&(df.bulk_operation==1)].shape[0]}")
print(f"    Intrusion bulk=1 : {df[(df.label==1)&(df.bulk_operation==1)].shape[0]}")
print()
print("  Write/Exec coverage (normal samples):")
print(f"    write > 0 : {(df[df.label==0]['write_count']>0).sum()} / {normal}")
print(f"    exec  > 0 : {(df[df.label==0]['exec_count']>0).sum()} / {normal}")
print("=" * 50)
print("  Saved to: dataset.csv")

df.to_csv("dataset.csv", index=False)
