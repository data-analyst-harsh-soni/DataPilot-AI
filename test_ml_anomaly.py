from app.services.ml_anomaly_detector import detect_ml_anomalies

result = detect_ml_anomalies(
    "data/raw/sales_data.csv"
)

print(result)