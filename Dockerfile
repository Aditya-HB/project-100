FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV HOST=0.0.0.0 PORT=8000 NARMADA_DB=/data/narmada.db
VOLUME /data
EXPOSE 8000
CMD ["python", "server.py"]
