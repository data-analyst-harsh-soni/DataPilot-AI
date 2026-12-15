
from app.services.data_profiler import profile_dataset

result = profile_dataset("data/raw/sales_data.csv")

print(result)
