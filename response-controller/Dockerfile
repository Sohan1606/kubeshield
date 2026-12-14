FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deps
WORKDIR /srv
COPY response-controller/requirements.lock /tmp/requirements.lock
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.lock && /venv/bin/pip check
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PATH=/venv/bin:$PATH PYTHONPATH=/srv:/srv/response-controller/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=deps /venv /venv
WORKDIR /srv
COPY kscore kscore/
COPY response-controller/app response-controller/app/
USER 10001:10001
EXPOSE 8090
CMD ["python","response-controller/app/main.py"]
