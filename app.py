"""WSGI entry point.

Development:  python app.py
Production:   gunicorn "app:app"  (see Procfile / render.yaml)
"""

from __future__ import annotations

import os

from stegapp import create_app
from stegapp.config import Config, DevelopmentConfig

# ``STEGAPP_ENV=development`` enables debug mode; anything else is production.
_env = os.environ.get("STEGAPP_ENV", "production").lower()
app = create_app(DevelopmentConfig if _env == "development" else Config)
app.config["_VERSION"] = __import__("stegapp").__version__


if __name__ == "__main__":
    app.run(
        host=os.environ.get("STEGAPP_HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", os.environ.get("STEGAPP_PORT", 5000))),
        debug=app.debug,
    )
