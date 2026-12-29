import os

# Fixed: credentials loaded from environment variables only
AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID", "")
API_TOKEN = os.getenv("API_TOKEN", "")
