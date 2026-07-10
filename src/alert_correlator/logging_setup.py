"""Logging configuration for the alert-correlator application.

Sets up standard Python logging, and attaches Google Cloud Logging when running
outside a local environment (and the client library is available).
"""

import logging
import os


def setup_logging() -> None:
    """Configure application-wide logging.

    Initialises standard Python logging with a consistent format, then attaches
    Google Cloud Logging unless ``ENV`` is ``local`` or the client library is not
    installed — local/offline dev needs no GCP dependency.
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if os.getenv("ENV") == "local":
        logging.info("Running locally. GCP logging is disabled.")
        return

    try:
        import google.cloud.logging

        client = google.cloud.logging.Client()
        client.setup_logging()
    except Exception as e:
        logging.warning(
            "Failed to initialise GCP logging: %s. Using local logging.",
            e,
        )
