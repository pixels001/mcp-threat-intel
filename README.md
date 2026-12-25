# MCP Threat Intelligence Server

An open-source Model Context Protocol (MCP) server that brings threat intelligence capabilities directly into AI assistants. It integrates multiple threat intelligence sources, analyzes indicators of compromise (IOCs), maps adversary activity to MITRE ATT&CK, and generates investigation reports.

The project is designed to make threat intelligence easier to access, investigate, and understand through an MCP-compatible client.

## Features

- **Multi-source threat intelligence:** Integrates VirusTotal, AbuseIPDB, NVD, and EPSS.
- **IOC investigation:** Supports threat intelligence lookups and analysis of indicators.
- **MITRE ATT&CK mapping:** Uses an ATT&CK technique dataset to provide context about adversary behavior.
- **CISA Known Exploited Vulnerabilities (KEV):** Retrieves and maintains the KEV catalog.
- **Caching:** Uses SQLite to reduce repeated external API requests.
- **Rate limiting:** Helps control requests to external services.
- **Audit logging:** Records relevant server activity for traceability.
- **Graph generation:** Produces visual representations of threat intelligence relationships.
- **Investigation reports:** Generates structured reports in Markdown and PDF formats.
- **MCP integration:** Exposes threat intelligence functionality to compatible AI clients.

## Architecture

The server is built in Python and communicates with MCP-compatible clients through standard input/output (stdio).

Its main components include:

| Component | Responsibility |
|---|---|
| `server.py` | Main MCP server and tool registration |
| `adapters/` | Integrations with external threat intelligence sources |
| `models.py` | Data models |
| `cache.py` | SQLite-based caching |
| `audit.py` | Audit logging |
| `ratelimit.py` | Request rate limiting |
| `sanitize.py` | Input and output sanitization |
| `graphing.py` | Threat intelligence graph generation |
| `reporting.py` | Investigation report generation |
| `reference/` | Reference data and ATT&CK mapping |
| `scripts/` | Data update and maintenance scripts |
| `tests/` | Automated tests |

## Requirements

- Python 3.12 or later
- Docker (for containerized deployment)
- API keys for the external services you want to use
- An MCP-compatible client, such as Claude Desktop

Python dependencies are listed in:

- `requirements.txt` — runtime dependencies.
- `requirements-dev.txt` — development and testing dependencies.

## Installation

Clone the repository:

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd mcp-threat-intel
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

For development and testing:

```bash
pip install -r requirements-dev.txt
```

## Configuration

Create your local environment file:

```bash
cp .env.example .env
```

Edit `.env` and provide the API keys for the services you want to use.

The project supports the following integrations:

| Service | Environment variable |
|---|---|
| VirusTotal | `VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY` |
| National Vulnerability Database | `NVD_API_KEY` |

Keep your `.env` file private. Never commit API keys or other credentials to version control.

The `.env.example` file contains the configuration variable names without real credentials.

## Running the Server

Activate the virtual environment and start the MCP server:

```bash
source venv/bin/activate
python server.py
```

**Important:** This is an MCP stdio server, not a web application. It communicates with an MCP client through standard input/output and waits for requests from that client. Running it directly in a terminal does not provide a browser-based interface.

## Docker Deployment

Build the Docker image:

```bash
docker build -t threat-intel-mcp:latest .
```

Create a persistent volume for application state:

```bash
docker volume create threat-intel-state
```

Run the container:

```bash
docker run --rm -i \
  --name threat-intel-mcp \
  --env-file .env \
  -v threat-intel-state:/state \
  -e THREAT_INTEL_LOG_DIR=/state/log-input \
  threat-intel-mcp:latest
```

The container runs as a non-root user. Persistent application state is stored in the mounted `/state` volume.

The server communicates over stdio, so the `-i` option is important when connecting it to an MCP client.

## MCP Client Integration

The server is designed to be launched by an MCP-compatible client.

For example, a Claude Desktop configuration can use a Docker-based MCP server entry. Adapt the paths to your local installation:

```json
{
  "mcpServers": {
    "threat-intel": {
      "command": "docker",
      "args": [
        "run",
        "--rm",
        "-i",
        "--env-file",
        "/absolute/path/to/mcp-threat-intel/.env",
        "-v",
        "threat-intel-state:/state",
        "-e",
        "THREAT_INTEL_LOG_DIR=/state/log-input",
        "threat-intel-mcp:latest"
      ]
    }
  }
}
```

Replace `/absolute/path/to/mcp-threat-intel/.env` with the actual path to your environment file.

Build the Docker image before starting the MCP client.

## Data Sources

The project integrates with several public and external threat intelligence sources:

- **VirusTotal:** File, domain, URL, and IP reputation intelligence.
- **AbuseIPDB:** IP address abuse and reputation information.
- **National Vulnerability Database (NVD):** Vulnerability information.
- **EPSS:** Exploit Prediction Scoring System data.
- **CISA KEV:** Known Exploited Vulnerabilities catalog.
- **MITRE ATT&CK:** Adversary tactics and techniques.

Availability and results depend on the external services, API access, and their respective rate limits.

## Testing

Run the automated test suite:

```bash
python -m pytest
```

The tests cover core functionality, including caching, server helpers, and threat intelligence adapter behavior.

## Project Structure

```text
mcp-threat-intel/
├── adapters/
│   ├── abuseipdb.py
│   ├── base.py
│   ├── epss.py
│   ├── nvd.py
│   └── virustotal.py
├── data/
│   └── attack_techniques.json
├── reference/
│   ├── attack_mapper.py
│   ├── kev.py
│   └── methodology.md
├── reports/
│   └── templates/
├── scripts/
│   ├── build_attack_index.py
│   ├── eval_report.py
│   └── update_kev.py
├── tests/
├── audit.py
├── cache.py
├── graphing.py
├── logtools.py
├── models.py
├── ratelimit.py
├── reporting.py
├── resources_prompts.py
├── sanitize.py
├── server.py
├── Dockerfile
├── docker-entrypoint.sh
├── requirements.txt
├── requirements-dev.txt
├── .env.example
├── .dockerignore
└── .gitignore
```

Local databases, logs, generated reports, downloaded raw datasets, virtual environments, and secrets are excluded from version control.

## Security Considerations

- Never commit `.env` or API credentials.
- Use `.env.example` as a template for local configuration.
- Keep API keys private and rotate them if they are exposed.
- Use appropriate API permissions and respect provider rate limits.
- Treat threat intelligence results as investigative evidence, not as a guarantee that an indicator is malicious or benign.
- Review generated reports and external intelligence before making security decisions.

## Limitations

- External intelligence depends on the availability and response limits of third-party services.
- Some integrations require API keys.
- Threat intelligence results may be incomplete or outdated.
- The server requires an MCP-compatible client for interactive use; it does not provide a standalone web interface.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

MITRE ATT&CK content included in this project is subject to MITRE's own terms of use. See [NOTICE](NOTICE) for attribution.

## Disclaimer

This project is intended for educational, research, and defensive cybersecurity purposes. It is provided as-is, without warranties. Users are responsible for ensuring that their use of the project and its data sources complies with applicable laws and service terms.
