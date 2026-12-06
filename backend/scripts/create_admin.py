"""CLI Script to Bootstrap or Securely Rotate SentinelAI Administrator Credentials.

Enforces secure password ingestion through:
1. Interactive terminal prompt with masked input (`getpass.getpass`)
2. Or the `ADMIN_PASSWORD` environment variable
3. Or the `--password` CLI flag (for automated CI/CD deployments)

The actual password is never hardcoded, logged, or stored in plaintext.
"""

import os
import sys
import getpass
import asyncio
import argparse
import logging
from pathlib import Path
from typing import Optional

# Add backend directory to sys.path
SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.core.security import hash_password
from app.db.database import db_manager, sanitize_mongodb_uri
from app.db.repositories import user_repository

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("create_admin")


async def bootstrap_admin(name: str, email: str, password: str, force_rotate: bool = False):
    """Creates a new administrator account or securely rotates credentials for an existing one."""
    if not password or len(password) < 8:
        logger.error("Administrator password must be at least 8 characters long.")
        return False

    connected = await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)
    if not connected:
        logger.error(
            "Could not connect to MongoDB (%s). Please check if MongoDB is running.",
            sanitize_mongodb_uri(settings.MONGODB_URI),
        )
        return False

    norm_email = email.strip().lower()
    pw_hash = hash_password(password)

    existing = await user_repository.get_by_email(norm_email)
    if existing:
        user_id = existing["user_id"]
        logger.info("Admin account '%s' (User ID: %s) already exists. Rotating credentials...", norm_email, user_id)
        if db_manager.db is None:
            logger.error("Database connection handle is not available.")
            return False
        collection = db_manager.db["users"]
        await collection.update_one(
            {"user_id": user_id},
            {"$set": {
                "name": name,
                "password_hash": pw_hash,
                "role": "ADMIN",
                "is_active": True,
            }}
        )
        logger.info("Successfully rotated administrator credentials for %s (role: ADMIN, is_active: True).", norm_email)
    else:
        created = await user_repository.create_user(
            name=name,
            email=norm_email,
            password_hash=pw_hash,
            role="ADMIN",
        )
        logger.info("Successfully provisioned new administrator account:")
        logger.info("  User ID: %s", created["user_id"])
        logger.info("  Name:    %s", created["name"])
        logger.info("  Email:   %s", created["email"])
        logger.info("  Role:    %s", created["role"])

    await db_manager.close()
    return True


def get_secure_password(cli_password: Optional[str] = None) -> str:
    """Securely resolves password from CLI argument, environment variable, or masked prompt."""
    if cli_password:
        return cli_password

    env_password = os.getenv("ADMIN_PASSWORD")
    if env_password:
        return env_password

    if sys.stdin.isatty():
        print("\n--- SentinelAI Administrator Credential Setup ---")
        while True:
            pwd = getpass.getpass("Enter new administrator password (min. 8 chars): ")
            if len(pwd) < 8:
                print("Error: Password must be at least 8 characters long. Please try again.")
                continue
            confirm = getpass.getpass("Confirm administrator password: ")
            if pwd != confirm:
                print("Error: Passwords do not match. Please try again.")
                continue
            return pwd

    raise ValueError(
        "No administrator password provided. Please supply the password via the "
        "ADMIN_PASSWORD environment variable, the --password flag, or an interactive terminal session."
    )


def main():
    parser = argparse.ArgumentParser(description="Create or securely rotate SentinelAI administrator credentials.")
    parser.add_argument("--name", default="Security Administrator", help="Full name of administrator")
    parser.add_argument("--email", default="admin@sentinel.ai", help="Corporate email address")
    parser.add_argument("--password", default=None, help="Administrator password (optional; securely prompted if omitted)")
    parser.add_argument("--rotate", action="store_true", help="Rotate password for existing administrator account")
    args = parser.parse_args()

    try:
        password = get_secure_password(args.password)
    except Exception as e:
        logger.error(str(e))
        sys.exit(1)

    success = asyncio.run(bootstrap_admin(args.name, args.email, password, force_rotate=args.rotate))
    if not success:
        sys.exit(1)


if __name__ == "__main__":
    main()
