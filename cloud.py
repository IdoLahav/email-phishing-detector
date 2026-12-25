"""Connects the web server to AWS: its settings, its secrets, Postgres and the shared cache."""
import datetime
import json
import logging
import os

import boto3
import psycopg
import redis
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from flask import Flask
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import Engine, create_engine

from app import Login, create_app
from detector import sender

SETTINGS = ("SITE_URL", "APP_SECRET_ID", "DATABASE_SECRET_ID", "DATABASE_HOST", "CACHE_HOST", "AWS_REGION")
SECRET_ERRORS = (BotoCoreError, ClientError, ValueError, KeyError, TypeError)
DAY = 86_400  # seconds
CACHE_SECONDS = 0.3  # the cache is there to save time, so a slow one is skipped
# Check that the server really is our database, and give up quickly on a connection that died.
DATABASE_OPTIONS = {
    "dbname": "detector", "sslmode": "verify-full", "sslrootcert": "/opt/detector/rds.pem", "connect_timeout": 5,
    "options": "-c statement_timeout=5000", "tcp_user_timeout": 10_000,
    "keepalives_idle": 10, "keepalives_interval": 5, "keepalives_count": 3,
}
log = logging.getLogger(__name__)


def open_secrets(region: str):
    """Return a client of AWS Secrets Manager that does not wait long."""
    limits = Config(connect_timeout=2, read_timeout=2, retries={"total_max_attempts": 2})
    return boto3.client("secretsmanager", region_name=region, config=limits)


def read_secret(secrets, secret_id: str) -> dict:
    """Return the content of one secret."""
    return json.loads(secrets.get_secret_value(SecretId=secret_id)["SecretString"])


class DatabasePassword:
    """Opens connections to Postgres. AWS replaces the password from time to time, so it is read again when refused."""

    def __init__(self, secrets, secret_id: str, host: str):
        """Remember where the password is, without reading it yet."""
        self.secrets, self.secret_id, self.host = secrets, secret_id, host
        self.login = None

    def read(self) -> dict:
        """Return the current username and password."""
        try:
            secret = read_secret(self.secrets, self.secret_id)
            return {"user": secret["username"], "password": secret["password"]}
        except SECRET_ERRORS as error:
            raise psycopg.OperationalError(f"cannot read the database password: {type(error).__name__}") from None

    def connect(self) -> psycopg.Connection:
        """Open a connection. If it fails and the password was replaced, try once more with the new one."""
        login = self.login = self.login or self.read()
        try:
            return psycopg.connect(host=self.host, **login, **DATABASE_OPTIONS)
        except psycopg.OperationalError as refusal:
            try:
                self.login = self.read()
            except psycopg.OperationalError:
                raise refusal from None
            if self.login == login:
                raise
        return psycopg.connect(host=self.host, **self.login, **DATABASE_OPTIONS)


def connect_database(secrets, secret_id: str, host: str) -> Engine:
    """Return the history database. A connection that died is replaced before it is used."""
    password = DatabasePassword(secrets, secret_id, host)
    return create_engine("postgresql+psycopg://", creator=password.connect, pool_pre_ping=True)


class DomainDates:
    """The registration dates of domains, shared by all the servers for a day. A failing cache is only a miss."""

    def __init__(self, cache):
        """Use this Redis client."""
        self.cache = cache

    def get(self, domain: str) -> datetime.datetime | None:
        """Return the date of a domain, or None if it is not known."""
        try:
            date = datetime.datetime.fromisoformat(self.cache.get(f"domain-date:{domain}") or "")
            return date if date.tzinfo else None
        except ValueError:
            return None
        except (redis.RedisError, OSError) as error:
            log.warning("The cache failed: %s", type(error).__name__)
            return None

    def set(self, domain: str, date: datetime.datetime) -> None:
        """Keep the date of a domain for a day."""
        try:
            self.cache.set(f"domain-date:{domain}", date.isoformat(), ex=DAY)
        except (redis.RedisError, OSError) as error:
            log.warning("The cache failed: %s", type(error).__name__)


def connect_cache(host: str) -> DomainDates:
    """Return the shared cache. Nothing is sent until it is used."""
    return DomainDates(redis.Redis(host=host, ssl=True, decode_responses=True, socket_timeout=CACHE_SECONDS,
                                   socket_connect_timeout=CACHE_SECONDS, retry=Retry(NoBackoff(), 0)))


def read_login(secrets, secret_id: str, site: str) -> Login:
    """Return who may use the site. An error here stops the server, so it never runs without a password."""
    try:
        secret = read_secret(secrets, secret_id)
        login = Login(secret["username"], secret["password"], secret["api_key"], site)
    except SECRET_ERRORS as error:
        raise RuntimeError(f"Cannot read the secret in APP_SECRET_ID: {type(error).__name__}") from None
    if not (login.username and login.password and login.api_key):
        raise RuntimeError("The secret in APP_SECRET_ID has an empty value.")
    return login


def create_cloud_app() -> Flask:
    """Build the web server for AWS."""
    settings = {name: os.environ.get(name) for name in SETTINGS}
    missing = [name for name, value in settings.items() if not value]
    if missing:
        raise RuntimeError(f"These settings are missing: {', '.join(missing)}")
    secrets = open_secrets(settings["AWS_REGION"])
    login = read_login(secrets, settings["APP_SECRET_ID"], settings["SITE_URL"])
    sender.shared_dates = connect_cache(settings["CACHE_HOST"])
    database = connect_database(secrets, settings["DATABASE_SECRET_ID"], settings["DATABASE_HOST"])
    return create_app(database, login=login)
