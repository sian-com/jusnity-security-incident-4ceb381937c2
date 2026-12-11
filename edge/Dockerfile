FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY edge.py .
COPY config/edge_config.json config/edge_config.json

# 層2：アプリは root ではなく専用の一般ユーザーで動かす
RUN useradd --system --no-create-home --uid 10001 labapp
USER 10001

EXPOSE 8080
CMD ["uvicorn", "edge:app", "--host", "0.0.0.0", "--port", "8080"]
