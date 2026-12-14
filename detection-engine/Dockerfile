FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deps
WORKDIR /srv
COPY detection-engine/requirements.lock /tmp/requirements.lock
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.lock && /venv/bin/pip check
# pip vendors its own dependencies. Keep it out of both runtime paths.
RUN /venv/bin/python -m pip uninstall -y pip

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
RUN apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends upgrade \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip \
    && rm -f /usr/local/bin/pip
ENV PATH=/venv/bin:$PATH PYTHONPATH=/srv:/srv/detection-engine PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
WORKDIR /srv
COPY --from=deps /venv /venv
COPY kscore kscore/
COPY rules rules/
COPY detection-engine/app detection-engine/app/
USER 10001:10001
EXPOSE 8080 50051
CMD ["uvicorn","app.main:create","--factory","--host","0.0.0.0","--port","8080","--no-proxy-headers","--no-access-log","--ws-max-size","8192","--limit-concurrency","200"]
