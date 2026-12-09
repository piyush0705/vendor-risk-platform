import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-change-me-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "instance", "vendorrisk.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WTF_CSRF_TIME_LIMIT = None
    ORGANISATION_NAME = os.environ.get("ORG_NAME", "Contoso Financial Services Ltd")
    # Monte Carlo default iterations for FAIR quantitative analysis
    FAIR_ITERATIONS = int(os.environ.get("FAIR_ITERATIONS", "20000"))


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    FAIR_ITERATIONS = 2000
