import os
from celery import Celery
from dotenv import load_dotenv

load_dotenv()

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery = Celery(
    "vulnscan",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["api.tasks"],
)

celery.conf.update(
    task_track_started=True,      # lets the API report "running"
    result_expires=86400,         # keep results for 24 hours
    task_soft_time_limit=60,      # stop scans that hang
    task_time_limit=90,
)