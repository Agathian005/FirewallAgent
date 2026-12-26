# Two images from one file. The agent image holds no firewall code and no database driver.
# The dashboard is built here, so nobody needs Node.js to run the project.
FROM node:22-alpine AS dashboard
WORKDIR /dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard ./
RUN npm run build

FROM python:3.13-slim AS base
RUN pip install --no-cache-dir uv==0.11.32
WORKDIR /app
ENV UV_PROJECT_ENVIRONMENT=/venv UV_LINK_MODE=copy PATH=/venv/bin:$PATH \
    PYTHONPATH=/app/src PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY pyproject.toml uv.lock ./
RUN useradd --create-home --uid 10001 app

FROM base AS server
RUN uv sync --frozen --no-dev --no-install-project --extra server
COPY src/firewallagent src/firewallagent
COPY migrations migrations
COPY demo_data demo_data
COPY --from=dashboard /dashboard/dist dashboard/dist
# The only two folders the server may write to. Volumes take over this owner.
RUN mkdir -p /data/documents /keys && chown -R app /data /keys && chmod 700 /keys
USER app
CMD ["uvicorn", "--factory", "firewallagent.main:create_app", "--host", "0.0.0.0", "--port", "8000"]

# The benchmark plays both sides, so it is the one image with the firewall and the agent.
FROM base AS evaluate
RUN uv sync --frozen --no-dev --no-install-project --extra server --extra agent --extra evaluation
COPY src src
COPY migrations migrations
COPY demo_data demo_data
COPY evaluation evaluation
RUN mkdir -p /data/documents /keys /results && chown -R app /data /keys /results
ENV MPLCONFIGDIR=/tmp/matplotlib
USER app
CMD ["python", "-m", "evaluation", "--to", "/results"]

FROM base AS agent
RUN uv sync --frozen --no-dev --no-install-project --extra agent
COPY src/demo_agent src/demo_agent
USER app
ENTRYPOINT ["python", "-m", "demo_agent"]
