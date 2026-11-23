"""Entry point: start the Data Sanitizer web server.

Run:
    python main.py

Then open: http://localhost:5000

Configuration is loaded from config.py and environment variables.
Debug mode is controlled by FLASK_ENV (defaults to production, debug off).
"""
import os
from app import app, Config

if __name__ == "__main__":
    app.run(debug=Config.DEBUG, port=int(os.environ.get("PORT", "5000")))
