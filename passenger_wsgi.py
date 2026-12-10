"""cPanel "Setup Python App" (Passenger) entry point.

Application startup file: passenger_wsgi.py
Application entry point:  application

All configuration comes from environment variables (set them in the cPanel app screen)
or from a .env file in the application root. See README.md.
"""

from expirivo.wsgi import application

__all__ = ["application"]
