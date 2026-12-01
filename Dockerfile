# identity.core container image. Python 3.13 is required by pyproject.toml.
# The server speaks plain HTTP: terminate TLS in front of it (see docs/DEPLOYMENT.md).
#
#   docker build -t identity-core:0.1.0 .
#   docker run --rm -p 8443:8443 -v identity-data:/data --env-file identity.env identity-core:0.1.0
#
# This file was written but NOT built in the environment where the software was developed (no container
# daemon was available there). See docs/DEPLOYMENT.md, "Status of the container packaging".

FROM python:3.13-slim-bookworm AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /src
COPY requirements.lock pyproject.toml README.md LICENSE ./
COPY src ./src
# Dependencies at the exact locked versions, then the application itself, all as wheels.
RUN pip wheel --wheel-dir /wheels -r requirements.lock \
 && pip wheel --wheel-dir /wheels --no-deps .

FROM python:3.13-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    IDENTITY_CORE_DB_PATH=/data/identity-core.db \
    IDENTITY_CORE_HOST=0.0.0.0 \
    IDENTITY_CORE_PORT=8443
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-index --find-links /wheels --no-cache-dir identity-core \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin identity \
 && mkdir /data && chown identity:identity /data
USER identity
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8443
# Liveness only; readiness (/readyz) also checks the database and the signing key.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os,sys,urllib.request as u; sys.exit(0 if u.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('IDENTITY_CORE_PORT','8443'), timeout=2).status == 200 else 1)"]
ENTRYPOINT ["identity-core"]
CMD ["serve"]
