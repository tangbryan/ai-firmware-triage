FROM python:3.12-slim

WORKDIR /app

# System deps kept minimal; sentence-transformers pulls torch (CPU) via pip.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Build artifacts (seed DB, vector index, trained model) at image build time so
# the container is ready to serve immediately.
RUN python scripts/seed_db.py && python -m aegis.ml.train

EXPOSE 8088
CMD ["uvicorn", "aegis.api.main:app", "--host", "0.0.0.0", "--port", "8088"]
