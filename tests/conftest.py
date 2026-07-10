import os

# Keep tests hermetic: never attach Cloud Logging or select GCP adapters when
# importing the app.
os.environ.setdefault("ENV", "local")
