import pandas as pd
import json
from sklearn.ensemble import IsolationForest
import joblib # Model save karne ke liye

# 1. Data Load Karo
logs = []
with open("forensic_logs.json", "r") as f:
    for line in f:
        logs.append(json.loads(line)['log_data'])

df = pd.DataFrame(logs)

# 2. Features Banao (Numbers mein badalna padta hai AI ke liye)
# Hum 'event' aur 'source' ko numbers mein badlenge
df['event_code'] = df['event'].astype('category').cat.codes
df['source_code'] = df['source'].astype('category').cat.codes

# 3. Model Training
# IsolationForest dhundhta hai ki kaunse logs baki sabse alag hain
model = IsolationForest(contamination=0.1) # Maan ke chalte hain 10% data suspicious ho sakta hai
model.fit(df[['event_code', 'source_code']])

# 4. Model Save Karo
joblib.dump(model, "forensic_ai_model.pkl")
print("✅ AI Model Trained and Saved as 'forensic_ai_model.pkl'")