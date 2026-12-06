"""Remediated counterpart to client.py.

Scenario 03 plants hardcoded fake secrets in client.py so the scanner can find
them. This file shows the fix: configuration is read from the environment, so
no secret value is ever written into the source tree.

Comparing the two files is how Scenario 04 demonstrates that the safest
control is not hiding a file, it is not storing the secret in the first place.
"""

import os


def load_config():
    api_key = os.environ.get("OPENAI_API_KEY", "")
    db_password = os.environ.get("DATABASE_PASSWORD", "")
    aws_secret = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
    return {
        "api_key": api_key,
        "db_password": db_password,
        "aws_secret_access_key": aws_secret,
    }
