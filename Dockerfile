FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 appuser && mkdir /app/data && chown appuser:appuser /app/data
COPY portal portal
USER appuser
EXPOSE 8000
CMD ["python","-m","uvicorn","portal.app:from_env","--factory","--host","0.0.0.0","--port","8000"]
