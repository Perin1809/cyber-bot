FROM python:3.12-slim

# Install Node.js 20 LTS for the Baileys WhatsApp bridge
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    gnupg \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Node.js Baileys dependencies
COPY wa_bridge/package.json wa_bridge/package.json
RUN npm --prefix wa_bridge install --omit=dev

# Copy application source
COPY . .

# Persistent data & logs directories (mount persistent volume to /app/data)
RUN mkdir -p /app/data /app/logs

ENV PYTHONUNBUFFERED=1
ENV DB_PATH=/app/data/sent_items.db
ENV BAILEYS_AUTH_DIR=/app/data/baileys_auth
ENV LOG_FILE=/app/logs/cyber_bot.log

CMD ["python", "main.py"]
