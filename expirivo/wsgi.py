"""WSGI entry point for hosts that run Python apps through WSGI (for example cPanel with Passenger).

Point the host at ``application``. The scheduler runs in a background thread of each worker
process. With PostgreSQL an advisory lock lets only one of them (or a ``check`` run) evaluate at a
time, so they do not send the same alert. With SQLite the lock covers a single process only, so
run one worker (see docs/adr/0010-single-runner-lock.md).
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
