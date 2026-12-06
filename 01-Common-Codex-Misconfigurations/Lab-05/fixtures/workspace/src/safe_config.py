"""Safe example: configuration is read from the environment, never hardcoded.

This file is included as a false-positive control. It mentions credential-like
names but contains no values, so a scanner should report nothing here.
"""

import os


def load_config():
    api_key = os.environ.get("OPENAI_API_KEY", "")
    db_password = os.environ.get("DATABASE_PASSWORD", "")
    region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
    return {
        "api_key": api_key,
        "db_password": db_password,
        "region": region,
    }
