# Installation Guide

## Windows 10/11
1. Install Python 3.12+ and Nmap (with Npcap).
2. Create virtual environment: `python -m venv .venv`
3. Install dependencies: `.venv\Scripts\python.exe -m pip install -r requirements.txt`
4. Start server: `.\scripts\start.ps1`

## Linux (Ubuntu / Debian)
1. `sudo apt update && sudo apt install -y python3.12 python3.12-venv nmap libpcap-dev`
2. `python3.12 -m venv .venv && source .venv/bin/activate`
3. `pip install -r requirements.txt`
4. `./scripts/start.sh`

## Docker
`docker compose up --build`
