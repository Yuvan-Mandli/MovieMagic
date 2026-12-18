# Movie Magic

A beginner-friendly cloud movie ticket booking web application built with **Python (Flask)**, **Boto3**, **Amazon EC2**, **Amazon DynamoDB**, **Amazon SNS**, and **AWS IAM**.

> **Lab Notice:** Designed for AWS training with synthetic sample data over HTTP on port `8000`. Real production deployments require HTTPS (TLS), domain configuration, and stronger operational hardening.

## Project Structure

```text
MovieMagic/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── book.html
│   └── bookings.html
├── app.py
├── requirements.txt
├── README.md
└── .gitignore
```

## AWS Resources Required (`us-east-1`)

| Resource | Name | Key Schema / Details |
| :--- | :--- | :--- |
| DynamoDB Table | `MovieMagic_Users` | Partition key: `email` (String), On-demand |
| DynamoDB Table | `MovieMagic_Movies` | Partition key: `movie_id` (String), On-demand |
| DynamoDB Table | `MovieMagic_Bookings` | Partition key: `user_email` (String), Sort key: `booking_id` (String), On-demand |
| SNS Topic | `MovieMagicBookingNotifications` | Standard topic with a confirmed Email subscription |
| IAM Role | `MovieMagicEC2Role` | EC2 instance role with least-privilege DynamoDB + SNS access |
| EC2 Instance | `MovieMagic-WebServer` | Amazon Linux 2023 (`t2.micro` or `t3.micro`), Security Group ports `22` & `8000` restricted to My IP |

## Environment Variables

```bash
export AWS_REGION="us-east-1"
export USERS_TABLE="MovieMagic_Users"
export MOVIES_TABLE="MovieMagic_Movies"
export BOOKINGS_TABLE="MovieMagic_Bookings"
export SNS_TOPIC_ARN="arn:aws:sns:us-east-1:<YOUR_ACCOUNT_ID>:MovieMagicBookingNotifications"
export FLASK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

## Setup & Run on EC2

```bash
git clone https://github.com/<YOUR_USERNAME>/MovieMagic.git
cd MovieMagic
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Set environment variables (see above), then start Gunicorn:
gunicorn --bind 0.0.0.0:8000 app:app
```

Open `http://<EC2_PUBLIC_IP>:8000` in your browser. Press `Ctrl + C` in the terminal to stop Gunicorn.

## SNS Email Delivery Note

Amazon SNS Standard topics deliver messages to **all confirmed subscribers** on the topic (shared-topic delivery). Confirm your test email address before testing bookings, and never publish passwords or sensitive personal information in SNS messages.
