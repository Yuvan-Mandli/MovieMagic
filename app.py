"""Movie Magic - Cloud-based movie ticket booking web application.

Uses Flask, Amazon DynamoDB (users, movies, bookings), and Amazon SNS
for booking confirmation notifications via an EC2 IAM instance role.
"""

from datetime import datetime, timezone
from decimal import Decimal
from functools import wraps
import hmac
import os
import re
import secrets
import uuid

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
USERS_TABLE_NAME = os.environ.get("USERS_TABLE", "MovieMagic_Users")
MOVIES_TABLE_NAME = os.environ.get("MOVIES_TABLE", "MovieMagic_Movies")
BOOKINGS_TABLE_NAME = os.environ.get("BOOKINGS_TABLE", "MovieMagic_Bookings")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

app = Flask(__name__)

_env_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
if not _env_secret:
    # Ephemeral fallback for single-process local testing only.
    _env_secret = secrets.token_hex(32)
    app.logger.warning(
        "FLASK_SECRET_KEY is not set; using an ephemeral key. "
        "Set FLASK_SECRET_KEY in your environment for persistent sessions."
    )
app.config["SECRET_KEY"] = _env_secret
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

SEAT_ROWS = ["A", "B", "C", "D"]
SEATS_PER_ROW = 6
ALL_SEATS = [f"{row}{col}" for row in SEAT_ROWS for col in range(1, SEATS_PER_ROW + 1)]
MAX_SEATS_PER_BOOKING = 6
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SAMPLE_MOVIES = [
    {
        "Movie_id": "mov-001",
        "title": "Skyline Horizon",
        "genre": "Sci-Fi",
        "city": "New York",
        "theater": "AMC Lincoln Square",
        "showtime": "2026-12-20 19:00",
        "price": Decimal("14.50"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {"A3": "seed-demo", "A4": "seed-demo"},
    },
    {
        "Movie_id": "mov-002",
        "title": "Midnight Express Run",
        "genre": "Action",
        "city": "New York",
        "theater": "Regal Times Square",
        "showtime": "2026-12-20 21:15",
        "price": Decimal("15.00"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {"B2": "seed-demo"},
    },
    {
        "Movie_id": "mov-003",
        "title": "Laughs on 5th Avenue",
        "genre": "Comedy",
        "city": "Chicago",
        "theater": "River East 21",
        "showtime": "2026-12-21 18:30",
        "price": Decimal("12.00"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {},
    },
    {
        "Movie_id": "mov-004",
        "title": "The Glass Harbor",
        "genre": "Drama",
        "city": "Chicago",
        "theater": "Music Box Theatre",
        "showtime": "2026-12-21 20:00",
        "price": Decimal("13.00"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {"C1": "seed-demo", "C2": "seed-demo"},
    },
    {
        "Movie_id": "mov-005",
        "title": "Solaris Protocol",
        "genre": "Sci-Fi",
        "city": "Austin",
        "theater": "Alamo Drafthouse South",
        "showtime": "2026-12-22 19:30",
        "price": Decimal("13.50"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {},
    },
    {
        "Movie_id": "mov-006",
        "title": "Lone Star Takedown",
        "genre": "Action",
        "city": "Austin",
        "theater": "Violet Crown Cinema",
        "showtime": "2026-12-22 21:00",
        "price": Decimal("14.00"),
        "total_seats": len(ALL_SEATS),
        "booked_seats": {"D5": "seed-demo"},
    },
]

# ---------------------------------------------------------------------------
# AWS Clients (initialized lazily so imports/tests work cleanly)
# ---------------------------------------------------------------------------
_dynamodb_resource = None
_sns_client = None


def get_dynamodb_resource():
    """Return a shared boto3 DynamoDB resource."""
    global _dynamodb_resource
    if _dynamodb_resource is None:
        _dynamodb_resource = boto3.resource("dynamodb", region_name=AWS_REGION)
    return _dynamodb_resource


def get_sns_client():
    """Return a shared boto3 SNS client."""
    global _sns_client
    if _sns_client is None:
        _sns_client = boto3.client("sns", region_name=AWS_REGION)
    return _sns_client


def get_tables():
    """Return DynamoDB table handles for users, movies, and bookings."""
    ddb = get_dynamodb_resource()
    return (
        ddb.Table(USERS_TABLE_NAME),
        ddb.Table(MOVIES_TABLE_NAME),
        ddb.Table(BOOKINGS_TABLE_NAME),
    )


# ---------------------------------------------------------------------------
# Security Helpers (CSRF + Session Auth)
# ---------------------------------------------------------------------------
def get_csrf_token():
    """Return or create the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_globals():
    """Expose CSRF token and current user details to all templates."""
    return {
        "csrf_token": get_csrf_token(),
        "current_user_email": session.get("user_email"),
        "current_user_name": session.get("user_name"),
    }


def verify_csrf():
    """Validate the submitted CSRF token against the session token."""
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


def login_required(view_func):
    """Redirect unauthenticated visitors to the login page."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Data & Notification Helpers
# ---------------------------------------------------------------------------
def format_aws_error(exc):
    """Return a concise, beginner-friendly message for AWS exceptions."""
    if isinstance(exc, NoCredentialsError):
        return (
            "AWS credentials not found. Attach the MovieMagicEC2Role IAM role to your "
            "EC2 instance or configure AWS credentials."
        )
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        return f"AWS error ({code}): {msg}"
    return f"AWS service error: {exc}"


def seed_movies_if_empty(movies_table):
    """Insert sample movies into DynamoDB when the movies table is empty."""
    scan_check = movies_table.scan(Limit=1)
    if scan_check.get("Items"):
        return

    for movie in SAMPLE_MOVIES:
        try:
            movies_table.put_item(
                Item=movie,
                ConditionExpression="attribute_not_exists(Movie_id)",
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code != "ConditionalCheckFailedException":
                raise


def fetch_all_movies(movies_table):
    """Scan all movies from DynamoDB, handling pagination."""
    items = []
    response = movies_table.scan()
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        response = movies_table.scan(ExclusiveStartKey=response["LastEvaluatedKey"])
        items.extend(response.get("Items", []))
    items.sort(key=lambda item: (item.get("city", ""), item.get("showtime", ""), item.get("title", "")))
    return items


def publish_booking_sns(booking):
    """Publish a non-sensitive booking confirmation message to Amazon SNS.

    Returns (sent: bool, detail: str).
    Note: Standard SNS email topics broadcast to all confirmed subscribers, so
    avoid including private user credentials or sensitive personal data.
    """
    if not SNS_TOPIC_ARN:
        return False, "SNS_TOPIC_ARN is not configured; email notification was skipped."

    seats_text = ", ".join(booking["seats"])
    subject = f"Movie Magic Booking Confirmed ({booking['booking_id']})"
    message = (
        "Movie Magic - Ticket Booking Confirmation\n"
        "-----------------------------------------\n"
        f"Booking Reference : {booking['booking_id']}\n"
        f"Movie             : {booking['movie_title']}\n"
        f"City              : {booking['city']}\n"
        f"Theater           : {booking['theater']}\n"
        f"Showtime          : {booking['showtime']}\n"
        f"Seats             : {seats_text}\n"
        f"Total Amount      : ${booking['total_amount']:.2f}\n"
        f"Status            : {booking['status']}\n"
        f"Booked At (UTC)   : {booking['created_at']}\n\n"
        "Note: Sent via Movie Magic shared lab SNS notification topic."
    )

    try:
        resp = get_sns_client().publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )
        return True, f"Confirmation sent via Amazon SNS (MessageId: {resp.get('MessageId')})."
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        return False, f"Booking saved, but SNS notification failed: {format_aws_error(exc)}"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    """Display searchable movie listings with live seat counts."""
    selected_city = request.args.get("city", "").strip()
    selected_genre = request.args.get("genre", "").strip()
    search_query = request.args.get("q", "").strip()

    movies = []
    cities = []
    genres = []
    aws_error = None

    try:
        _, movies_table, _ = get_tables()
        seed_movies_if_empty(movies_table)
        all_movies = fetch_all_movies(movies_table)

        cities = sorted({m.get("city", "") for m in all_movies if m.get("city")})
        genres = sorted({m.get("genre", "") for m in all_movies if m.get("genre")})

        for movie in all_movies:
            if selected_city and movie.get("city", "").lower() != selected_city.lower():
                continue
            if selected_genre and movie.get("genre", "").lower() != selected_genre.lower():
                continue
            if search_query:
                haystack = (
                    f"{movie.get('title', '')} {movie.get('city', '')} "
                    f"{movie.get('genre', '')} {movie.get('theater', '')}"
                ).lower()
                if search_query.lower() not in haystack:
                    continue

            total_seats = int(movie.get("total_seats", len(ALL_SEATS)))
            booked_map = movie.get("booked_seats", {}) or {}
            available_count = max(0, total_seats - len(booked_map))
            movies.append(
                {
                    "movie_id": movie["Movie_id"],
                    "title": movie.get("title", "Untitled"),
                    "genre": movie.get("genre", "General"),
                    "city": movie.get("city", "Unknown"),
                    "theater": movie.get("theater", "Main Screen"),
                    "showtime": movie.get("showtime", ""),
                    "price": float(movie.get("price", Decimal("0.00"))),
                    "total_seats": total_seats,
                    "available_seats": available_count,
                }
            )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        aws_error = format_aws_error(exc)

    return render_template(
        "index.html",
        movies=movies,
        cities=cities,
        genres=genres,
        selected_city=selected_city,
        selected_genre=selected_genre,
        search_query=search_query,
        aws_error=aws_error,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    """Create a new user account in DynamoDB."""
    if session.get("user_email"):
        return redirect(url_for("index"))

    if request.method == "POST":
        verify_csrf()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(full_name) < 2 or len(full_name) > 80:
            flash("Full name must be between 2 and 80 characters.", "danger")
            return render_template("register.html", full_name=full_name, email=email)

        if not EMAIL_REGEX.match(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html", full_name=full_name, email=email)

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "danger")
            return render_template("register.html", full_name=full_name, email=email)

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html", full_name=full_name, email=email)

        try:
            users_table, _, _ = get_tables()
            users_table.put_item(
                Item={
                    "email": email,
                    "full_name": full_name,
                    "password_hash": generate_password_hash(password),
                    "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
                ConditionExpression="attribute_not_exists(email)",
            )
            flash("Registration successful! Please log in with your new account.", "success")
            return redirect(url_for("login"))
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                flash("An account with this email already exists. Please log in.", "warning")
            else:
                flash(format_aws_error(exc), "danger")
        except (BotoCoreError, NoCredentialsError) as exc:
            flash(format_aws_error(exc), "danger")

        return render_template("register.html", full_name=full_name, email=email)

    return render_template("register.html", full_name="", email="")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing user against DynamoDB."""
    if session.get("user_email"):
        return redirect(url_for("index"))

    next_url = request.args.get("next", "")

    if request.method == "POST":
        verify_csrf()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        next_url = request.form.get("next", "").strip()

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("login.html", email=email, next_url=next_url)

        try:
            users_table, _, _ = get_tables()
            resp = users_table.get_item(Key={"email": email})
            user = resp.get("Item")

            if not user or not check_password_hash(user.get("password_hash", ""), password):
                flash("Invalid email or password.", "danger")
                return render_template("login.html", email=email, next_url=next_url)

            session.clear()
            session["user_email"] = user["email"]
            session["user_name"] = user.get("full_name", user["email"])
            get_csrf_token()
            flash(f"Welcome back, {session['user_name']}!", "success")

            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("index"))
        except (ClientError, BotoCoreError, NoCredentialsError) as exc:
            flash(format_aws_error(exc), "danger")
            return render_template("login.html", email=email, next_url=next_url)

    return render_template("login.html", email="", next_url=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    """Clear the user session."""
    verify_csrf()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/book/<movie_id>", methods=["GET", "POST"])
def book_movie(movie_id):
    """Display seat map for a movie and process atomic seat bookings."""
    try:
        _, movies_table, bookings_table = get_tables()
        resp = movies_table.get_item(Key={"Movie_id": movie_id})
        movie = resp.get("Item")
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(format_aws_error(exc), "danger")
        return redirect(url_for("index"))

    if not movie:
        flash("Selected movie was not found.", "danger")
        return redirect(url_for("index"))

    booked_map = movie.get("booked_seats", {}) or {}
    price_decimal = Decimal(str(movie.get("price", "0.00")))

    if request.method == "POST":
        verify_csrf()
        if not session.get("user_email"):
            flash("Please log in before booking tickets.", "warning")
            return redirect(url_for("login", next=url_for("book_movie", movie_id=movie_id)))

        raw_seats = request.form.getlist("seats")
        selected_seats = sorted(set(s.strip().upper() for s in raw_seats if s.strip()))

        if not selected_seats:
            flash("Please select at least one available seat.", "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))

        if len(selected_seats) > MAX_SEATS_PER_BOOKING:
            flash(f"You can book at most {MAX_SEATS_PER_BOOKING} seats per transaction.", "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))

        invalid_seats = [s for s in selected_seats if s not in ALL_SEATS]
        if invalid_seats:
            flash(f"Invalid seat selection: {', '.join(invalid_seats)}.", "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))

        booking_id = f"BK-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        total_amount = (price_decimal * Decimal(len(selected_seats))).quantize(Decimal("0.01"))

        expr_names = {f"#s{i}": seat for i, seat in enumerate(selected_seats)}
        set_clauses = [f"booked_seats.#s{i} = :bid" for i in range(len(selected_seats))]
        cond_clauses = [f"attribute_not_exists(booked_seats.#s{i})" for i in range(len(selected_seats))]

        try:
            movies_table.update_item(
                Key={"Movie_id": movie_id},
                UpdateExpression="SET " + ", ".join(set_clauses),
                ConditionExpression=" AND ".join(cond_clauses),
                ExpressionAttributeNames=expr_names,
                ExpressionAttributeValues={":bid": booking_id},
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                flash(
                    "One or more selected seats were just booked by another user. "
                    "Please choose different seats.",
                    "warning",
                )
            else:
                flash(format_aws_error(exc), "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))
        except (BotoCoreError, NoCredentialsError) as exc:
            flash(format_aws_error(exc), "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))

        booking_record = {
            "user_email": session["user_email"],
            "booking_id": booking_id,
            "movie_id": movie_id,
            "movie_title": movie.get("title", "Untitled"),
            "city": movie.get("city", ""),
            "theater": movie.get("theater", ""),
            "showtime": movie.get("showtime", ""),
            "seats": selected_seats,
            "total_amount": total_amount,
            "status": "CONFIRMED",
            "created_at": created_at,
        }

        try:
            bookings_table.put_item(
                Item=booking_record,
                ConditionExpression="attribute_not_exists(user_email) AND attribute_not_exists(booking_id)",
            )
        except (ClientError, BotoCoreError, NoCredentialsError) as exc:
            # Compensating rollback so seats are not left locked if booking write fails.
            try:
                remove_clauses = [f"booked_seats.#s{i}" for i in range(len(selected_seats))]
                movies_table.update_item(
                    Key={"Movie_id": movie_id},
                    UpdateExpression="REMOVE " + ", ".join(remove_clauses),
                    ExpressionAttributeNames=expr_names,
                )
            except Exception:
                app.logger.exception("Failed to roll back seats after booking write failure.")
            flash(f"Could not save booking: {format_aws_error(exc)}", "danger")
            return redirect(url_for("book_movie", movie_id=movie_id))

        sns_ok, sns_detail = publish_booking_sns(
            {
                **booking_record,
                "total_amount": float(total_amount),
            }
        )
        flash(
            f"Booking {booking_id} confirmed for seats {', '.join(selected_seats)}!",
            "success",
        )
        flash(sns_detail, "info" if sns_ok else "warning")
        return redirect(url_for("my_bookings"))

    seat_grid = []
    for row in SEAT_ROWS:
        row_seats = []
        for col in range(1, SEATS_PER_ROW + 1):
            seat_id = f"{row}{col}"
            row_seats.append(
                {
                    "id": seat_id,
                    "booked": seat_id in booked_map,
                }
            )
        seat_grid.append({"row": row, "seats": row_seats})

    movie_view = {
        "movie_id": movie["Movie_id"],
        "title": movie.get("title", "Untitled"),
        "genre": movie.get("genre", ""),
        "city": movie.get("city", ""),
        "theater": movie.get("theater", ""),
        "showtime": movie.get("showtime", ""),
        "price": float(price_decimal),
        "total_seats": int(movie.get("total_seats", len(ALL_SEATS))),
        "available_seats": max(0, int(movie.get("total_seats", len(ALL_SEATS))) - len(booked_map)),
    }

    return render_template(
        "book.html",
        movie=movie_view,
        seat_grid=seat_grid,
        max_seats=MAX_SEATS_PER_BOOKING,
    )


@app.route("/bookings", methods=["GET"])
@login_required
def my_bookings():
    """Show bookings belonging strictly to the currently logged-in user."""
    user_email = session["user_email"]
    bookings = []
    aws_error = None

    try:
        _, _, bookings_table = get_tables()
        resp = bookings_table.query(
            KeyConditionExpression=Key("user_email").eq(user_email)
        )
        raw_items = resp.get("Items", [])
        raw_items.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        for item in raw_items:
            bookings.append(
                {
                    "booking_id": item.get("booking_id", ""),
                    "movie_title": item.get("movie_title", ""),
                    "city": item.get("city", ""),
                    "theater": item.get("theater", ""),
                    "showtime": item.get("showtime", ""),
                    "seats": ", ".join(item.get("seats", [])),
                    "total_amount": float(item.get("total_amount", Decimal("0.00"))),
                    "status": item.get("status", "CONFIRMED"),
                    "created_at": item.get("created_at", ""),
                }
            )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        aws_error = format_aws_error(exc)

    return render_template("bookings.html", bookings=bookings, aws_error=aws_error)


if __name__ == "__main__":
    # Restricted local test server only (debug disabled). Use Gunicorn on EC2.
    app.run(host="127.0.0.1", port=8000, debug=False)
