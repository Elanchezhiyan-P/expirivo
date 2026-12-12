"""WSGI entry point for hosts that run Python apps through WSGI (for example cPanel with Passenger).

Point the host at ``application``. The scheduler runs in a background thread of each worker
process; the alert records are unique per item, threshold, expiry date and channel, so several
workers never send an alert twice.
"""

from a2wsgi import ASGIMiddleware

from .config import load_config, load_dotenv
from .runtime import build, setup_logging

load_dotenv()
_cfg = load_config()
setup_logging(_cfg)
_runtime = build(_cfg, allow_pending_key=True)
_runtime.scheduler.start()
application = ASGIMiddleware(_runtime.app())
