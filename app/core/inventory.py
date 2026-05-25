import json
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parents[2] / "data" / "devices.json"

def load_devices() -> list:
    if not DATA_FILE.exists():
        return []

    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)
