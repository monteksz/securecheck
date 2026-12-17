"""Handler package. Importing it registers every handler."""
from ..registry import load_handler_modules

load_handler_modules()
