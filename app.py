"""Web server: receives an email file, runs the detector and keeps a history of the scans."""
import datetime
import hashlib
import hmac
import ipaddress
import os
import traceback
from dataclasses import dataclass

from flask import Flask, abort, jsonify, request, send_from_directory
from sqlalchemy import JSON, Engine, Index, Text, create_engine, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, defer, mapped_column
from werkzeug.exceptions import HTTPException, Unauthorized

from detector import analyze
from detector.headers import InvalidEmail
from detector.parsing import MAX_FILE_SIZE
from detector.scoring import PHISHING_SCORE

LISTED_SCANS = 50
UPLOAD_EXTRA = 100_000  # an upload is a little larger than the file inside it
TABLE_LOCK = 1  # any number, as long as every server uses the same one
TOO_LARGE = "The file is larger than 10MB."


class Base(DeclarativeBase):
    """The tables of the history."""


class Scan(Base):
    """One scan in the history. The text of the email is saved inside the result, but its attachments never are."""
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime.datetime]  # always UTC
    file_hash: Mapped[str] = mapped_column(Text)
    sender: Mapped[str] = mapped_column(Text)
    sender_address: Mapped[str] = mapped_column(Text)
    subject: Mapped[str] = mapped_column(Text)
    score: Mapped[int]
    verdict: Mapped[str] = mapped_column(Text)
    result: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (Index("flagged_senders", "sender_address", "score"), Index("same_email", "file_hash"))

    def summary(self) -> dict:
        """Return the scan as one row of the history list."""
        return {"id": self.id, "created_at": f"{self.created_at.isoformat()}+00:00", "sender": self.sender,
                "subject": self.subject, "score": self.score, "verdict": self.verdict}

    def details(self) -> dict:
        """Return everything that is known about the scan."""
        return {**self.result, **self.summary()}


@dataclass(frozen=True, repr=False)  # without repr, the secrets cannot be printed by mistake
class Login:
    """Who may use the site. The key is for programs, and it can only scan."""
    username: str
    password: str
    api_key: str


def same(first: str, second: str) -> bool:
    """Compare two secrets in a time that does not tell how much of them is equal."""
    return hmac.compare_digest(first.encode(), second.encode())


def check_login(login: Login | None) -> None:
    """Refuse a request that may not enter. Without a login, only this computer may enter."""
    if request.endpoint == "health":  # the load balancer has no password
        return
    if login is None:
        if not ipaddress.ip_address(request.remote_addr or "0.0.0.0").is_loopback:
            abort(403, "This server has no password, so it only answers its own computer.")
        return
    if request.endpoint == "page":  # it holds nothing secret, and it has the login form
        return
    try:
        sent = request.authorization
    except ValueError:  # letters that are not ASCII
        sent = None
    has_key = sent and sent.type == "bearer" and same(sent.token or "", login.api_key)
    has_password = sent and sent.type == "basic" and same(f"{sent.username}:{sent.password}",
                                                          f"{login.username}:{login.password}")
    if not has_password and not (has_key and request.endpoint == "scan"):
        # Without the header WWW-Authenticate, so that the page asks for the password and not the browser. The browser
        # then never adds the password by itself, and another site cannot use it.
        raise Unauthorized("Enter the username and the password.")


def read_upload() -> bytes:
    """Return the content of the uploaded email file."""
    upload = request.files.get("email")
    if upload is None:
        abort(400, "Choose an email file to scan.")
    with upload.stream as file:  # a large upload waits in a temporary file, which closing removes
        raw = file.read()
    if len(raw) > MAX_FILE_SIZE:
        abort(413, TOO_LARGE)
    return raw


def prepare(engine: Engine) -> None:
    """Create the table if it is missing. The lock makes servers that start together do it one after the other."""
    with engine.begin() as connection:
        if engine.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(:lock)"), {"lock": TABLE_LOCK})
        Base.metadata.create_all(connection)


def was_flagged(engine, address: str, file_hash: str) -> bool:
    """Check whether a different email from this address was found to be likely phishing."""
    query = select(Scan.id).where(Scan.sender_address == address, Scan.score >= PHISHING_SCORE,
                                  Scan.file_hash != file_hash).limit(1)
    with Session(engine) as session:
        return session.scalar(query) is not None


def scanned_before(engine, file_hash: str) -> dict | None:
    """Return how many times this same email was already scanned and the last result, or None if this is the first."""
    with Session(engine) as session:
        same_email = Scan.file_hash == file_hash
        last = session.scalar(select(Scan).where(same_email).order_by(Scan.id.desc()).limit(1).options(defer(Scan.result)))
        if last is None:
            return None
        count = session.scalar(select(func.count()).select_from(Scan).where(same_email))
        return {"count": count, "score": last.score, "verdict": last.verdict}


def save_scan(engine, result: dict, file_hash: str) -> dict:
    """Add a result to the history and return the saved scan."""
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)  # SQLite cannot save a time zone
    columns = {name: result[name] for name in ("sender", "sender_address", "subject", "score", "verdict")}
    with Session(engine) as session:
        scan = Scan(created_at=now, file_hash=file_hash, result=result, **columns)
        session.add(scan)
        session.commit()
        return scan.details()


def create_app(database: str | Engine | None = None, network: bool = True, login: Login | None = None) -> Flask:
    """Build the web server. The history is in SQLite unless DATABASE_URL names another database."""
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE + UPLOAD_EXTRA
    if not isinstance(database, Engine):
        database = create_engine(database or os.environ.get("DATABASE_URL") or "sqlite:///scans.db")
    app.extensions["database"] = database
    is_ready = False

    def history() -> Engine:
        """Return the database, with its table. A database server may be down now and work later, so this can be late."""
        nonlocal is_ready
        if not is_ready:
            prepare(database)
            is_ready = True
        return database

    if database.dialect.name == "sqlite":  # a file is always there
        history()
    app.before_request(lambda: check_login(login))

    @app.get("/")
    def page():
        """Show the web page."""
        return send_from_directory(app.root_path, "index.html")

    @app.post("/api/scan")
    def scan():
        """Check an uploaded email and save the result."""
        raw = read_upload()
        # A pasted email has other line ends than the same email in a file.
        file_hash = hashlib.sha256(raw.replace(b"\r\n", b"\n").strip()).hexdigest()
        # Each database call opens and closes its own session, so none is held while the detector uses the network.
        result = analyze(raw, network=network, flagged_before=lambda address: was_flagged(history(), address, file_hash))
        before = scanned_before(history(), file_hash)
        return save_scan(history(), {**result.to_dict(), "scanned_before": before}, file_hash)

    @app.get("/api/scans")
    def scans():
        """List the newest scans."""
        with Session(history()) as session:
            return jsonify([scan.summary() for scan in
                            session.scalars(select(Scan).order_by(Scan.id.desc()).limit(LISTED_SCANS)
                                                                    .options(defer(Scan.result)))])

    @app.get("/api/scans/<int(max=2147483647):scan_id>")  # the largest id that a database can hold
    def one_scan(scan_id):
        """Return one earlier scan."""
        with Session(history()) as session:
            scan = session.get(Scan, scan_id)
            return scan.details() if scan else abort(404, "This scan does not exist.")

    @app.get("/health")
    def health():
        """Tell whether the server works. A server is not replaced because its database is down."""
        return {"status": "ok"}

    @app.get("/health/database")
    def database_health():
        """Tell whether the history works."""
        with Session(history()) as session:
            session.execute(select(Scan.id).limit(1))
        return {"status": "ok"}

    @app.errorhandler(Exception)
    def show_error(error):
        """Turn every failure into a JSON answer. Its text is not logged, because it can hold email content."""
        if isinstance(error, InvalidEmail):
            return {"error": str(error)}, 400
        if isinstance(error, HTTPException):
            response = error.get_response()
            response.data = app.json.dumps({"error": TOO_LARGE if error.code == 413 else error.description})
            response.content_type = "application/json"
            return response
        place = traceback.extract_tb(error.__traceback__)[-1]
        app.logger.error("%s failed: %s at %s:%s", request.path, type(error).__name__,
                         os.path.basename(place.filename), place.lineno)
        if isinstance(error, SQLAlchemyError):
            return {"error": "The scan history is not available. Try again later."}, 503
        return {"error": "Something went wrong. Try again later."}, 500

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
