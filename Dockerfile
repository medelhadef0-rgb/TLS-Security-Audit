FROM python:3.14-slim

WORKDIR /app

COPY . .

RUN mkdir -p reports

CMD ["python", "-u", "main.py"]
