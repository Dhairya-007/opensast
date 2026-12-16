# Intentionally insecure. See README.md.
FROM python:3.9

# No USER directive: the container runs as root.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . /app
WORKDIR /app

# Secret baked into an image layer.
ENV API_TOKEN="ghp_000000000000000000000000000000000000"

CMD ["python", "app.py"]
