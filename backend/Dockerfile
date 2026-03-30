FROM mcr.microsoft.com/powershell:lts-ubuntu-22.04

# Install python and related dependencies
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    libpq-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# The existing PowerShell scripts use relative path `..\hosts.txt`. Let's copy everything.
# We will copy backend requirements first for caching
COPY backend/requirements.txt ./backend/
# We need to install system-wide or inside venv if passing PEP 668. Wait, in ubuntu 22.04 python 3.10 handles it mostly fine if we use --break-system-packages or just run normally in docker.
RUN python3 -m pip install --upgrade pip || true
RUN python3 -m pip install -r backend/requirements.txt

# Copy the entire project to get the Scripts and backend
COPY . .

WORKDIR /app/backend

# Run FastAPI server
CMD ["python3", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
