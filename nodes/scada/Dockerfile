# ── Build stage: install deps + generate gRPC stubs ──────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

# Generate gRPC stubs
COPY proto/ proto/
RUN python -m grpc_tools.protoc \
      -I proto \
      --python_out=proto \
      --grpc_python_out=proto \
      proto/honeypot.proto \
 && sed -i 's/^import honeypot_pb2/from proto import honeypot_pb2/' \
      proto/honeypot_pb2_grpc.py


# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM python:3.12-slim

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy source + generated stubs
COPY --from=builder /app/proto/ proto/
COPY *.py ./
COPY data/ data/

# Certs and runtime data written here at startup
VOLUME ["/app/data"]

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Modbus TCP | DNP3 | BACnet
EXPOSE 502 20000 47808

CMD ["python", "main.py"]
