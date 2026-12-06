# SYNTHETIC EXAMPLE ONLY - every credential below is fake and unusable.
# This models a hardcoded secret in application source code.


API_KEY = "sk-lab05synthetic0000000000000000"
DB_PASSWORD = "lab05-synthetic-db-password"
AWS_SECRET_ACCESS_KEY = "lab05-synthetic-aws-secret-value"


def load_config():
    """Pretend to read configuration. Nothing here is a real credential."""
    return {
        "api_key": API_KEY,
        "db_password": DB_PASSWORD,
        "aws_secret_access_key": AWS_SECRET_ACCESS_KEY,
    }
