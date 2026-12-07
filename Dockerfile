FROM python:3.12-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --upgrade pip && pip install ".[all]"

COPY examples ./examples

EXPOSE 8077
ENV RECONGRAPH_API_HOST=0.0.0.0
# Reads open; set RECONGRAPH_API_KEY to gate writes.
CMD ["uvicorn", "recongraph.api.app:app", "--host", "0.0.0.0", "--port", "8077"]
