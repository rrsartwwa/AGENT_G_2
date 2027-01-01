FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements-worker.lock.txt ./
RUN python -m pip install --no-cache-dir --upgrade 'pip>=26.2,<27' \
	&& python -m pip install --no-cache-dir --require-hashes --no-deps -r requirements-worker.lock.txt
COPY worker ./worker
USER 10001:10001
CMD ["python", "-m", "worker.main"]
