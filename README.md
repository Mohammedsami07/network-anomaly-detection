# 🔐 Network Anomaly Detection System

**By Mohammed Sami Amanullah**  
MSc Cybersecurity Risk Management, University of Galway, Ireland

---

## 📌 What This Project Does
Detects anomalous (potentially malicious) network traffic using Machine Learning.  
Trained on the NSL-KDD dataset — the industry standard benchmark for network intrusion detection research.

## 📊 Results
- Total Connections Analysed: 25,192
- Normal Traffic: 22,672
- Anomalies Detected: 2,520
- Anomaly Rate: 10%

![Results](results.png)

## 🎯 Why It Matters
- SOC analysts deal with thousands of alerts daily
- This tool automatically flags suspicious connections
- Reduces manual investigation time significantly
- Maps to **NIST CSF: Detect (DE.AE-1, DE.AE-2)**

## 🛠️ Tech Stack
- Python 3.x
- scikit-learn (Isolation Forest Algorithm)
- pandas (data processing)
- matplotlib (visualisation)
- Dataset: NSL-KDD (University of New Brunswick)

## 🚀 How to Run
1. Clone this repo
2. Install requirements:
   pip install pandas scikit-learn matplotlib
3. Run:
   python anomaly_detection.py
4. Dataset downloads automatically ✅

## 📚 Skills Demonstrated
- Machine Learning for cybersecurity
- Network traffic analysis
- Anomaly detection (Isolation Forest)
- Data preprocessing & visualisation
- NIST Cybersecurity Framework mapping