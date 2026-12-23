FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN pip install --no-cache-dir ".[otlp]" && useradd --create-home agent && install -d -o agent /data
COPY --from=web /web/dist web/dist
USER agent
VOLUME /data
EXPOSE 8080
CMD ["controlroom", "--data", "/data", "serve", "--host", "0.0.0.0"]
