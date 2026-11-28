FROM python:3.12.15-slim@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=2
WORKDIR /app
RUN apt-get update -qq && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-runtime.lock /app/requirements-runtime.lock
RUN pip install --no-cache-dir --no-compile --only-binary=:all: --require-hashes \
    -r /app/requirements-runtime.lock
COPY ml /app/ml
COPY api/app /app/api/app
COPY config /app/config
COPY scripts/enroll_context_baseline.py /app/scripts/enroll_context_baseline.py
COPY docs/development-runtime/predict.py /app/docs/development-runtime/predict.py
COPY docs/lab-response/lab_runtime /app/docs/lab-response/lab_runtime
COPY docs/lab-response/assets /app/docs/lab-response/assets
RUN chmod -R a+rX /app
USER 65532:65532
ENV PYTHONPATH=/app:/app/docs/lab-response
ENTRYPOINT ["python", "-B", "-m", "lab_runtime.service"]
