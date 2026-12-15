from app.services.anomaly_intelligence import generate_anomaly_report

result = generate_anomaly_report(
    "data/raw/sales_data.csv"
)

print(result)