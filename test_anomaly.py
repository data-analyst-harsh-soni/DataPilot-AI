from app.services.anomaly_detector import detect_anomalies

result = detect_anomalies(
    "data/raw/sales_data.csv"
)

print(result)