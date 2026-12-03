FROM python:3.11-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml .
COPY app ./app
COPY fixtures ./fixtures
# Tests ship with the runtime image so the validator can resolve mitigation test references in /api/v1/validation.
COPY tests ./tests
RUN pip install --no-cache-dir .

FROM base AS test
RUN pip install --no-cache-dir '.[test]'
CMD ["python", "-m", "pytest", "-q"]

FROM base AS runtime
RUN useradd --create-home service
USER service
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log"]
