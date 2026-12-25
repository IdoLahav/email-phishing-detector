"""Web server: receives an email file, runs the detector and keeps a history of the scans."""
import datetime
import hashlib
import os
import traceback

from flask import Flask, abort, jsonify, request, send_from_directory
from sqlalchemy import JSON, Index, Text, create_engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from werkzeug.exceptions import HTTPException

from detector import analyze
from detector.headers import InvalidEmail
from detector.parsing import MAX_FILE_SIZE
from detector.scoring import PHISHING_SCORE

LISTED_SCANS = 50
UPLOAD_EXTRA = 100_000  # an upload is a little larger than the file inside it
TOO_LARGE = "The file is larger than 10MB."


class Base(DeclarativeBase):
    """The tables of the history."""


class Scan(Base):
    """One scan in the history. The body of the email and its attachments are never saved."""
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
    __table_args__ = (Index("flagged_senders", "sender_address", "score"),)

    def summary(self) -> dict:
        """Return the scan as one row of the history list."""
        return {"id": self.id, "created_at": f"{self.created_at.isoformat()}+00:00", "sender": self.sender,
                "subject": self.subject, "score": self.score, "verdict": self.verdict}

    def details(self) -> dict:
        """Return everything that is known about the scan."""
        return {**self.result, **self.summary()}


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


def was_flagged(engine, address: str, file_hash: str) -> bool:
    """Check whether a different email from this address was found to be likely phishing."""
    query = select(Scan.id).where(Scan.sender_address == address, Scan.score >= PHISHING_SCORE,
                                  Scan.file_hash != file_hash).limit(1)
    with Session(engine) as session:
        return session.scalar(query) is not None


def save_scan(engine, result: dict, file_hash: str) -> dict:
    """Add a result to the history and return the saved scan."""
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)  # SQLite cannot save a time zone
    columns = {name: result[name] for name in ("sender", "sender_address", "subject", "score", "verdict")}
    with Session(engine) as session:
        scan = Scan(created_at=now, file_hash=file_hash, result=result, **columns)
        session.add(scan)
        session.commit()
        return scan.details()


def create_app(database_url: str | None = None, network: bool = True) -> Flask:
    """Build the web server. The history is in SQLite unless DATABASE_URL names another database."""
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE + UPLOAD_EXTRA
    engine = create_engine(database_url or os.environ.get("DATABASE_URL") or "sqlite:///scans.db")
    app.extensions["database"] = engine
    Base.metadata.create_all(engine)

    @app.get("/")
    def page():
        """Show the web page."""
        return send_from_directory(app.root_path, "index.html")

    @app.post("/api/scan")
    def scan():
        """Check an uploaded email and save the result."""
        raw = read_upload()
        file_hash = hashlib.sha256(raw).hexdigest()
        # Each database call opens and closes its own session, so none is held while the detector uses the network.
        result = analyze(raw, network=network, flagged_before=lambda address: was_flagged(engine, address, file_hash))
        return save_scan(engine, result.to_dict(), file_hash)

    @app.get("/api/scans")
    def scans():
        """List the newest scans."""
        with Session(engine) as session:
            return jsonify([scan.summary() for scan in
                            session.scalars(select(Scan).order_by(Scan.id.desc()).limit(LISTED_SCANS))])

    @app.get("/api/scans/<int(max=2147483647):scan_id>")  # the largest id that a database can hold
    def one_scan(scan_id):
        """Return one earlier scan."""
        with Session(engine) as session:
            scan = session.get(Scan, scan_id)
            return scan.details() if scan else abort(404, "This scan does not exist.")

    @app.get("/health")
    def health():
        """Tell whether the server and its database work."""
        with Session(engine) as session:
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
