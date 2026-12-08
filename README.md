# IncidentIQ

AI-assisted incident report and timeline generator for cybersecurity logs.
This is a demo. It uses synthetic data only.

## What it does

- Ingests CSV, JSON and TXT logs with validation and normalization.
- Extracts IOCs (IPs, domains, URLs, hashes) and verifies each one against the source evidence.
- Builds a timeline with gaps, conflicts and rule-based hypotheses. Hypotheses are kept separate from confirmed events.
- Produces an investigation report (sections A to H) using an offline, deterministic demo provider.
- Blocks export until the report checks pass. Exports to Markdown and PDF.

## Requirements

- Windows 10 or 11
- Python 3.13
- PowerShell

## Setup

```powershell
cd incidentiq
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

## Generate synthetic data

```powershell
python scripts\generate_synthetic_data.py
```

## Run tests

```powershell
pytest -v
```

## Run the API

```powershell
uvicorn app.main:create_app --factory --reload
```

Open `http://127.0.0.1:8000/docs` for the API docs.

## Run the dashboard

```powershell
streamlit run app\dashboard\streamlit_app.py
```

Open `http://localhost:8501`. Use the sidebar to upload a file or load the synthetic sample.

## Exports

Reports are written to `reports\output\` as `.md` or `.pdf`. Export is blocked unless the report checks pass.

## Security notes

- Never commit `.env`. It is listed in `.gitignore`.
- Use synthetic or sanitized logs only. Real incident data needs a privacy and legal review first.
- Uploads are checked for extension, size and UTF-8 encoding before parsing.
- Log text is treated as untrusted data. Closing tags and code fences are removed before any AI step.
- The AI step returns recommendations only. It takes no action on any system.
- Rule-based hypotheses are never shown as confirmed findings.
- Synthetic data uses RFC 5737 documentation IP ranges and `.invalid` domains.

## Limitations

- The default provider is rule-based. No live LLM call is made yet.
- Only three rule patterns are detected: brute force, privilege change and malware execution.
- The timeline chart uses a fixed UTC offset. There is no timezone selector yet.
- The dashboard layout and PDF output are checked manually. Tests cover only the logic behind them.

## Docker (optional)

Requires Docker Desktop.

```powershell
docker build -t incidentiq .
docker run -p 8501:8501 incidentiq
```

Then open `http://localhost:8501`.

## Project layout

```
app/
  core/          settings and logging
  ingestion/     upload validation, parsing and normalization
  ioc/           IOC extraction
  verification/  evidence-based verification
  timeline/      timeline builder and chart
  ai/            evidence pack, prompt, providers and engine
  validation/    upload and report checks
  dashboard/     Streamlit app and services
  export/        Markdown, PDF and export gate
  schemas/       Pydantic models
scripts/         synthetic data generator
tests/           pytest suite
```