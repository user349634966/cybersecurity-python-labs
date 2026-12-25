from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATABASE_PATH = BASE_DIR / "data" / "lab3.sqlite3"
SEED_PATH = BASE_DIR / "data" / "seed.json"
SCHEMA_PATH = BASE_DIR / "schema.sql"

APP_TITLE = "Реєстр вразливостей робочих станцій"
APP_VERSION = "1.0.0"

RISK_THRESHOLD = 8.0

ALLOWED_CATEGORIES = {
    "os",
    "browser",
    "office",
}
