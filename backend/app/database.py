from collections.abc import Iterator
from functools import cache
import os
from typing import Annotated

from fastapi import Depends, HTTPException
from sqlalchemy import create_engine
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session


def database_url() -> URL:
    configured = os.environ.get("FORENSICS_DATABASE_URL")
    if configured:
        try:
            url = make_url(configured)
        except ArgumentError:
            raise ValueError("Use a valid PostgreSQL connection URL.") from None
        if url.drivername != "postgresql+psycopg":
            raise ValueError("Use a postgresql+psycopg connection URL.")
        return url

    password = os.environ.get("FORENSICS_DB_PASSWORD")
    if not password:
        raise ValueError("Configure FORENSICS_DATABASE_URL or FORENSICS_DB_PASSWORD.")
    return URL.create(
        "postgresql+psycopg",
        username="forensic_app",
        password=password,
        host=os.environ.get("FORENSICS_DB_HOST", "127.0.0.1"),
        database="forensic_workbench",
    )


@cache
def engine_for(url: URL):
    return create_engine(url, pool_pre_ping=True, hide_parameters=True, connect_args={"connect_timeout": 5})


def get_session() -> Iterator[Session]:
    try:
        url = database_url()
    except ValueError:
        raise HTTPException(503, "The database is not configured.") from None
    with Session(engine_for(url), expire_on_commit=False) as session:
        yield session


DatabaseSession = Annotated[Session, Depends(get_session)]
