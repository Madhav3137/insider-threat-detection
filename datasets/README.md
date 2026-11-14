# Datasets Directory

This directory holds the raw and processed CERT Insider Threat benchmark data.

## Current Files
- `cert-r4.2.zip` (7.14 GB): The raw CERT Release 4.2 compressed archive. (Ignored by Git)

## Structure (Phase 2+)
- `raw/`: Uncompressed telemetry CSVs (`logon.csv`, `device.csv`, `http.csv`, `email.csv`, `file.csv`, etc.)
- `processed/`: Cleaned and aggregated user-behavior daily/weekly feature matrices.

> Raw CSV files and ZIP archives are excluded from Git to prevent repository bloat.
