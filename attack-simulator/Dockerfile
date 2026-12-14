FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deps
COPY attack-simulator/requirements.lock /tmp/requirements.lock
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.lock && /venv/bin/pip check
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PYTHONPATH=/srv PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv
COPY --from=deps /venv /venv
COPY kscore/events.py kscore/events.py
COPY detection-engine/app/ingestion/telemetry_pb2*.py app/ingestion/
COPY attack-simulator/scenarios scenarios/
COPY attack-simulator/replay.py .
USER 10001:10001
EXPOSE 19101
ENTRYPOINT ["/venv/bin/python","replay.py"]
