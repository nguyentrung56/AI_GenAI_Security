
import os
from dotenv import load_dotenv

load_dotenv()

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_MODEL = os.getenv(
    "OPENROUTER_MODEL",
    "openrouter/free"
)

TOTAL_CASES = 60

EXPERIMENT_MODES = [
    "baseline",
    "protected"
]

TEMPERATURE = 0.4
MAX_TOKENS = 2000
