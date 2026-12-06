FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HTTP_LOG_FILE=/var/log/cybertrap/http_events.json

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd --gid 10001 decoy \
    && useradd --uid 10001 --gid 10001 --no-create-home decoy \
    && mkdir -p /var/log/cybertrap \
    && chown 10001:10001 /var/log/cybertrap

COPY . .

USER 10001:10001

# Events persist when /var/log/cybertrap is mounted as a volume
# (scripts/lab_setup.sh does this).
VOLUME ["/var/log/cybertrap"]

EXPOSE 8080

CMD ["python", "app.py"]
