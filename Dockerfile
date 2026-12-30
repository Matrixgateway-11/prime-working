# Prime Working — Cloud Run
# The server (admin/server.py) uses only the Python stdlib, no pip deps.
# Cloud Run injects PORT; we bind all interfaces and trust the proxy for real IPs.

FROM python:3.11-slim

WORKDIR /app

# Server reads HOST/PORT/TRUST_PROXY from the environment.
ENV HOST=0.0.0.0 \
    TRUST_PROXY=1

# PORT is set by Cloud Run at runtime; declare it for the image.
EXPOSE 8080

# Copy the whole site + admin backend.
COPY . .

# Keep the image tidy and ensure no local PII database ships in.
RUN rm -rf admin/data .git .DS_Store

CMD ["python3", "admin/server.py"]
