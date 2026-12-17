# DataShield Pro

Open-source security monitoring toolkit for small organizations without dedicated security staff.

## What it does
- Monitors folders for ransomware-like file encryption (.locked, .encrypted, .crypt)
- Detects unusual file change volume (anti-hack heuristic)
- Logs incidents to JSON with timestamp, module, description, and action
- Audits listening ports via PowerShell
- Includes an attack simulator for testing without real malware

## Why it matters
Small NGOs, clinics, and local businesses cannot afford enterprise SIEM tools. DataShield Pro provides baseline ransomware detection and incident logging on Windows, with no cloud dependency and no vendor lock-in.

## How to run
1. Install Python 3.10+
2. `pip install -r requirements.txt`
3. `python datashield_pro.py`
4. Click "Añadir Carpeta a Proteger", then "Iniciar Escudo Automático"
5. Use "Simular Ataque" to test detection

## Build
Run `crear_datashield.bat` or `build.bat` on Windows to generate the executable.

## Current status
Working prototype v2.5. No external users yet. This Fellowship will fund the first pilot with small organizations and remove the hardware lock for an open-source release.