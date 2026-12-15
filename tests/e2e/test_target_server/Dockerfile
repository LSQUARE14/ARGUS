FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY server.py /app/server.py

USER 65534:65534

EXPOSE 8080

CMD ["python", "/app/server.py"]
