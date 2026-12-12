import argparse
from getpass import getpass

from pydantic import ValidationError
from sqlalchemy.orm import Session

from .auth import EmailAlreadyRegistered, Registration, create_account
from .database import database_url, engine_for
from .models import RoleName


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Create a Forensic Workbench administrator.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args(argv)

    password = getpass("Administrator password (12–128 characters): ")
    if password != getpass("Confirm administrator password: "):
        parser.error("Passwords did not match.")
    try:
        registration = Registration(email=args.email, display_name=args.name, password=password)
    except ValidationError:
        parser.error("Enter a valid email, a name, and a password with 12–128 characters.")

    try:
        url = database_url()
    except ValueError as exc:
        parser.error(str(exc))
    with Session(engine_for(url), expire_on_commit=False) as session:
        try:
            user = create_account(session, registration, RoleName.ADMINISTRATOR)
        except EmailAlreadyRegistered:
            parser.error("This email is already registered. Use a separate administrator email.")
    print(f"Administrator created: {user.email}")


if __name__ == "__main__":
    main()
