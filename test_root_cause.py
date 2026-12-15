from app.services.root_cause_analyzer import investigate_anomalies

print(
    investigate_anomalies("data/raw/sales_data.csv")
)