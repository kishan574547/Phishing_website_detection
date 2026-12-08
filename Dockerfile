# Stage 1: Build React + Vite Frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: FastAPI + ML + Native C99 Engine Runtime
FROM python:3.11-slim AS runtime
WORKDIR /app

# Install C99 build tools and lightweight runtime libs for OpenCV headless
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend, ML source, native C source, models, data, and reports
COPY backend/ ./backend/
COPY src/ ./src/
COPY c_engine/ ./c_engine/
COPY data/ ./data/
COPY models/ ./models/
COPY reports/ ./reports/

# Compile native C99 engine binary for Linux runtime
RUN gcc -std=c99 -O2 -Wall -Wextra -I./c_engine/include \
    ./c_engine/src/url_parser.c \
    ./c_engine/src/lexical.c \
    ./c_engine/src/rule_engine.c \
    ./c_engine/src/main.c \
    -o ./c_engine/c_engine -lm

# Copy compiled frontend static SPA from Stage 1
COPY --from=frontend-builder /frontend/dist ./frontend/dist

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
