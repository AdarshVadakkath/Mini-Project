import pandas as pd
import numpy as np

np.random.seed(42)

data = []

# Generating Normal Behavior

for _ in range(500):
  data.append([
    np.random.randint(5,50), #open count
    np.random.randint(10,100), #read count
    np.random.randint(5,60), #write count
    np.random.randint(1,10), #exec count
    np.random.randint(0,5), #delete count
    np.random.randint(0,3), #chmod count
    0, #privilege used
    0 ,#bulk operation
    0, #label(Normal)

  ])


#Generate Attack Behavior

for _ in range(500):
  data.append([
    np.random.randint(5,500), #open count
    np.random.randint(20,1000), #read count
    np.random.randint(150,800), #write count
    np.random.randint(10,50), #exec count
    np.random.randint(20,200), #delete count
    np.random.randint(5,20), #chmod count
    1, #privilege used
    1 ,#bulk operation 
    1, #label(Normal)

  ])

columns = [
  "open_count",
  "read_count",
  "write_count",
  "exec_count",
  "delete_count",
  "chmod_count",
  "privilege_used",
  "bulk_operation",
  "label"
]

df = pd.DataFrame(data,columns=columns)

df.to_csv("dataset.csv",index=False)

print("Dataset created successfully!")