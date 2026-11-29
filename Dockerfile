FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY pyproject.toml ./
COPY src ./src
COPY spec ./spec
COPY tests ./tests
COPY eval ./eval
COPY formal ./formal
COPY policy ./policy
COPY db ./db
RUN useradd --create-home app && mkdir -p /keys /keys-public && chown -R app /app /keys /keys-public
USER app
EXPOSE 8000
CMD ["uvicorn", "guardian.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
