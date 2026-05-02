# ================================================
# Network Anomaly Detection System
# By: Mohammed Sami Amanullah
# MSc Cybersecurity Risk Management, Univ of Galway
# ================================================

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
import matplotlib.pyplot as plt
import urllib.request
import os
import warnings
warnings.filterwarnings('ignore')

print("=" * 50)
print("  Network Anomaly Detection System")
print("  By Mohammed Sami Amanullah")
print("=" * 50)
print()

# --- AUTO DOWNLOAD DATASET ---
url = "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B_20Percent.txt"
filename = "KDDTrain+.txt"

if not os.path.exists(filename):
    print("[0/5] Downloading dataset automatically...")
    urllib.request.urlretrieve(url, filename)
    print("    Dataset downloaded ✅")
else:
    print("[0/5] Dataset already exists, skipping download ✅")

# --- STEP 1: Load the dataset ---
print("[1/5] Loading dataset...")
columns = [
    'duration', 'protocol_type', 'service', 'flag',
    'src_bytes', 'dst_bytes', 'land', 'wrong_fragment',
    'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted',
    'num_root', 'num_file_creations', 'num_shells',
    'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate',
    'same_srv_rate', 'diff_srv_rate', 'srv_diff_host_rate',
    'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
    'label', 'difficulty'
]

df = pd.read_csv(filename, names=columns)
print(f"    Loaded {len(df)} network connections ✅")

# --- STEP 2: Encode text columns ---
print("[2/5] Processing data...")
le = LabelEncoder()
for col in ['protocol_type', 'service', 'flag']:
    df[col] = le.fit_transform(df[col])

features = ['duration', 'protocol_type', 'src_bytes',
            'dst_bytes', 'count', 'srv_count',
            'serror_rate', 'dst_host_count']
X = df[features]
print("    Data processed ✅")

# --- STEP 3: Train the model ---
print("[3/5] Training anomaly detection model...")
model = IsolationForest(
    n_estimators=100,
    contamination=0.1,
    random_state=42
)
df['anomaly_score'] = model.fit_predict(X)
df['anomaly'] = df['anomaly_score'].apply(
    lambda x: 'ANOMALY' if x == -1 else 'NORMAL'
)
print("    Model trained ✅")

# --- STEP 4: Show results ---
print("[4/5] Analysing results...")
normal = len(df[df['anomaly'] == 'NORMAL'])
anomaly = len(df[df['anomaly'] == 'ANOMALY'])
total = len(df)

print()
print("  ┌─────────────────────────────────┐")
print("  │         DETECTION RESULTS       │")
print("  ├─────────────────────────────────┤")
print(f"  │  Total Connections : {total:<12}│")
print(f"  │  Normal Traffic    : {normal:<12}│")
print(f"  │  Anomalies Found   : {anomaly:<12}│")
print(f"  │  Anomaly Rate      : {anomaly/total*100:.1f}%{'':<9}│")
print("  └─────────────────────────────────┘")
print()

# --- STEP 5: Save charts ---
print("[5/5] Saving charts...")

fig, axes = plt.subplots(1, 2, figsize=(12, 5))
fig.suptitle('Network Anomaly Detection Results', fontsize=14, fontweight='bold')

colors = ['#2ecc71', '#e74c3c']
axes[0].bar(['Normal', 'Anomaly'], [normal, anomaly], color=colors, edgecolor='black')
axes[0].set_title('Traffic Classification')
axes[0].set_ylabel('Number of Connections')
for i, v in enumerate([normal, anomaly]):
    axes[0].text(i, v + 10, str(v), ha='center', fontweight='bold')

axes[1].pie([normal, anomaly], labels=['Normal', 'Anomaly'],
            colors=colors, autopct='%1.1f%%', startangle=90)
axes[1].set_title('Traffic Distribution')

plt.tight_layout()
plt.savefig('results.png', dpi=150, bbox_inches='tight')
plt.close()

print("    Charts saved as results.png ✅")
print()
print("=" * 50)
print("  ✅ PROJECT COMPLETE!")
print("  Check your folder for results.png")
print("=" * 50)