FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt
RUN useradd --create-home app \
    && install -d -m 0700 -o app -g app /home/app/evidence-keys \
    && install -m 0600 -o app -g app /dev/null /home/app/evidence-keys/.initialized
COPY app ./app
COPY alembic.ini .
COPY migrations ./migrations
USER app
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

