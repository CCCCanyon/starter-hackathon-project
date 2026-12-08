# 🛡️ ShieldEdu — AI Prompt Safety & Academic Privacy Auditor

> **305 CodeFest Edition — December 2026 (Session B Virtual)**  
> **Tracks**: Best Overall (Devpost) · **MLH Best Use of Snowflake** · **Kaggle Build with Gemma**  
> **Themes**: Cybersecurity · Education · Beginner Friendly

## 💡 Inspiration
Students, educators, and university researchers use generative AI daily—often pasting sensitive lab records, student emails, API keys, or untrusted prompts straight into chatbots. **ShieldEdu** acts as a lightweight, real-time pre-flight security firewall for educational AI workflows: it catches prompt injections, jailbreaks, and accidental PII leaks *before* data leaves the classroom, and automatically produces a clean, safe rewrite.

## ✨ What It Does
- **Real-Time Security & Privacy Auditing (Google Gemma)**: Scores prompts (`0–100`), classifies threats (`Prompt Injection`, `PII / Privacy Leak`, `Jailbreak Attempt`, `Academic Integrity Risk`, `Safe Academic Use`), explains why a prompt is risky, and generates an anonymized safe rewrite.
- **Cloud Telemetry & Trend Analytics (Snowflake Data Cloud)**: Logs every audit into `SHIELDEDU_DB.AUDIT_SCHEMA.SHIELDEDU_AUDIT_LOGS` and visualizes campus-wide threat vectors and severity distributions in real time.
- **Automated Executive Safety Briefs (Snowflake Cortex AI)**: Executes `SNOWFLAKE.CORTEX.COMPLETE` directly inside Snowflake to summarize recent security telemetry into actionable guidance for instructors and IT teams.
- **Zero-Friction Reproducibility**: Works out-of-the-box with a deterministic local fallback and SQLite sandbox if cloud keys are not provided, then seamlessly switches to live Google Gemma + Snowflake Cloud once credentials are added.

## 🏗️ Architecture
```text
[Streamlit Web UI]
       │
       ├──► [Google Gemma API (gemma-4-31b-it)] ──► Risk Score + Flags + Safe Rewrite
       │
       └──► [Snowflake Data Cloud]
               ├──► Table: SHIELDEDU_AUDIT_LOGS (Live Telemetry & Charts)
               └──► SNOWFLAKE.CORTEX.COMPLETE() (Executive Safety Brief)
```

## 🚀 Quick Start

### 1. Clone & Install
```bash
git clone https://github.com/CCCCanyon/starter-hackathon-project.git
cd starter-hackathon-project
pip install -r requirements.txt
```

### 2. Configure Environment (Optional for Demo, Required for Live Cloud)
```bash
cp .env.example .env
# Add your free Google AI Studio key (for Gemma) and Snowflake trial credentials
```
To initialize the Snowflake database and table, run `snowflake_setup.sql` inside a Snowflake Worksheet.

### 3. Launch ShieldEdu
```bash
streamlit run app.py
```
Open `http://localhost:8501` in your browser, select any built-in test preset, and click **Run Gemma Security Audit & Log to Snowflake**.

## 📂 Project Structure
- `app.py` — Streamlit multi-tab web application (Auditor, Snowflake Analytics, Architecture)
- `gemma_auditor.py` — Google Gemma REST API integration with JSON parsing and offline heuristic fallback
- `snowflake_client.py` — Snowflake connector, audit telemetry queries, and `SNOWFLAKE.CORTEX.COMPLETE` brief generator
- `snowflake_setup.sql` — One-click SQL setup script for Snowflake DB, schema, table, and seed data
- `requirements.txt` — Python dependencies
- `.env.example` — Environment variable template
