import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, classification_report

#Load dataset
df = pd.read_csv("dataset.csv")

#Split features and label
X = df.drop("label", axis=1)
y = df["label"]

#Train-test split (80% training, 20% testing)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

print("Dataset loaded successfully.")
print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))



#Training Random Forest

rf = RandomForestClassifier()
rf.fit(X_train, y_train)

rf_prediction = rf.predict(X_test)
rf_accuracy = accuracy_score(y_test, rf_prediction)

print("\nRandom Forest Accuracy:", rf_accuracy)
print(classification_report(y_test, rf_prediction))



#Training SVM

svm = SVC(probability=True)
svm.fit(X_train, y_train)

svm_prediction = svm.predict(X_test)
svm_accuracy = accuracy_score(y_test, svm_prediction)

print("\nSVM Accuracy:", svm_accuracy)
print(classification_report(y_test, svm_prediction))



#Saving Best Model

if rf_accuracy > svm_accuracy:
    joblib.dump(rf, "model.pkl")
    print("\nRandom Forest selected and saved as model.pkl")
else:
    joblib.dump(svm, "model.pkl")
    print("\nSVM selected and saved as model.pkl")

print("\nTraining completed successfully!")
