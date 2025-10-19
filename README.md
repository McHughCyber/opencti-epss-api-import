# OpenCTI EPSS API Import Connector

[![Build, Test, and Security Pipeline](https://github.com/McHughCyber/opencti-epss-api-import/actions/workflows/build-test-sbom.yml/badge.svg)](https://github.com/McHughCyber/opencti-epss-api-import/actions/workflows/build-test-sbom.yml)

The EPSS API connector is a standalone Python process that fetches Exploit Prediction Scoring System (EPSS) data from FIRST.org and updates all Vulnerability entities in OpenCTI with current exploitation probability and percentile data.

## Features

- **Daily EPSS Updates**: Automatically refreshes all CVE EPSS scores daily
- **Bulk Processing**: Efficiently updates all vulnerabilities in OpenCTI database
- **CSV Data Source**: Downloads compressed CSV snapshots for optimal performance
- **Custom Properties**: Adds EPSS score and percentile to Vulnerability entities
- **State Management**: Tracks last successful run and handles incremental updates
- **Error Recovery**: Robust retry logic and graceful error handling
- **Docker Ready**: Containerized deployment with health checks
- **Resource Efficient**: Minimal memory footprint with streaming CSV parsing

## Import Modes

The connector supports two operational modes:

### Update-Only Mode (Default)
- Updates existing Vulnerability entities with EPSS scores
- Does not create new vulnerabilities
- Suitable for environments with existing vulnerability data
- Configured with `EPSS_IMPORT_MODE=update-only`

### Create-and-Update Mode
- Creates new Vulnerability entities for CVEs not in OpenCTI
- Updates all existing vulnerabilities with EPSS scores
- Enables comprehensive vulnerability database management
- Configured with `EPSS_IMPORT_MODE=create-and-update`

#### CVE Filtering Options
When using create-and-update mode, you can filter which CVEs to create based on:
- **EPSS Score Threshold**: `EPSS_CVE_FILTER_MIN_SCORE` (0.0-1.0)
- **Percentile Threshold**: `EPSS_CVE_FILTER_MIN_PERCENTILE` (0.0-1.0)
- **Batch Size**: `EPSS_CREATE_BATCH_SIZE` (10-200)

Example: Only create vulnerabilities for CVEs with EPSS score ≥ 0.1 and percentile ≥ 0.1:
```yaml
EPSS_IMPORT_MODE: "create-and-update"
EPSS_CVE_FILTER_MIN_SCORE: 0.1
EPSS_CVE_FILTER_MIN_PERCENTILE: 0.1
EPSS_CREATE_BATCH_SIZE: 50
```

## Requirements

- OpenCTI Platform version 5.12.0 or higher
- Python 3.8+
- Internet access to FIRST.org EPSS API
- Docker (for containerized deployment)

## EPSS Data

The Exploit Prediction Scoring System (EPSS) provides:

- **EPSS Score**: Probability of exploitation in the next 30 days (0.0-1.0)
- **Percentile**: Ranking compared to all other CVEs (0.0-1.0)
- **Daily Updates**: Fresh data published daily by FIRST.org

For more information about EPSS, visit [FIRST.org EPSS](https://www.first.org/epss/).

## Docker Image

### Using Pre-built Images

Pull the latest image from GitHub Container Registry:
```bash
docker pull ghcr.io/mchughcyber/opencti-epss-api-import:latest
```

Available tags:
- `main` - Latest build from main branch
- `v1.0.0` - Specific version releases

### Building Locally

For development or customization:
```bash
docker build -t opencti-epss-api-import .
```

## Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/McHughCyber/opencti-epss-api-import.git
cd epss-api-import
```

### 2. Configure Environment

Copy the example environment file and update with your OpenCTI configuration:

```bash
# Copy the example environment file
cp .env.example .env

# Edit the configuration
nano .env
```

Required configuration:
```bash
# Required: OpenCTI Configuration
OPENCTI_URL=http://opencti:8080
OPENCTI_TOKEN=your_opencti_token_here

# Optional: Connector Configuration
EPSS_UPDATE_INTERVAL=PT24H
CONNECTOR_LOG_LEVEL=info
```

### 3. Deploy with Docker

**Option A: Using the deployment script (recommended)**
```bash
# Deploy the connector
./deploy.sh

# Check status
./deploy.sh status

# View logs
./deploy.sh logs
```

**Option B: Manual deployment**
```bash
# Start the connector
docker-compose up -d
```

### 4. Monitor EPSS Updates

The connector will update all vulnerabilities with EPSS scores:

```bash
# Monitor logs in real-time
docker-compose logs -f

# Check specific progress
docker-compose logs --tail=50
```

**Expected Update Process:**
1. **Download**: Downloads daily EPSS CSV from FIRST.org
2. **Parse**: Processes compressed CSV data
3. **Query**: Retrieves all vulnerabilities from OpenCTI
4. **Match**: Matches CVE IDs to EPSS scores
5. **Update**: Updates vulnerabilities with EPSS data

**Sample Log Output:**
```
Downloaded EPSS data: 150,000 CVEs
Retrieved 25,000 vulnerabilities from OpenCTI
Updated 20,000 vulnerabilities with EPSS scores
EPSS update completed successfully
```

## Configuration

### Environment Variables

| Variable | Description | Default | Recommended |
|----------|-------------|---------|-------------|
| `OPENCTI_URL` | OpenCTI platform URL | `http://localhost:8080` | `http://opencti_opencti_1:8080` |
| `OPENCTI_TOKEN` | OpenCTI API token | Required | Get from OpenCTI admin panel |
| `EPSS_UPDATE_INTERVAL` | Update interval | `PT24H` | `PT24H` (daily) |
| `EPSS_BATCH_SIZE` | Vulnerabilities per batch | `100` | `100` (recommended) |
| `EPSS_API_TIMEOUT` | HTTP timeout (seconds) | `60` | `60` (recommended) |
| `CONNECTOR_LOG_LEVEL` | Logging level | `info` | `debug` for initial setup |
| `CONNECTOR_CONFIDENCE_LEVEL` | Confidence level | `70` | `70` (recommended) |
| `TLP_LEVEL` | TLP marking level | `TLP:CLEAR` | `TLP:CLEAR` (recommended) |

### Configuration Modes

#### Daily Update Mode (Default)
- Updates all vulnerabilities with fresh EPSS scores
- Runs every 24 hours
- Efficient bulk processing
- Recommended for production

## STIX Objects Updated

### Vulnerability SDO
The connector updates existing Vulnerability objects with:

- **x_opencti_epss_score**: Exploitation probability (0.0-1.0)
- **x_opencti_epss_percentile**: Percentile ranking (0.0-1.0)

These fields are visible in OpenCTI's vulnerability detail view and can be used for:
- Filtering vulnerabilities by exploitation risk
- Creating reports and dashboards
- Prioritizing remediation efforts
- Risk assessment workflows

## Architecture

### Data Flow

```
FIRST.org EPSS API → CSV Download → Parse & Validate → OpenCTI Query → Match CVEs → Bulk Update
        ↓                ↓              ↓                ↓              ↓           ↓
    Daily CSV        Gzip Decompress  Data Validation  Get All Vulns  CVE Match   Update Properties
```

### Processing Stages

1. **Download**: Downloads daily EPSS CSV from FIRST.org
2. **Parse**: Decompresses and parses CSV data
3. **Query**: Retrieves all vulnerabilities from OpenCTI
4. **Match**: Matches CVE IDs between EPSS data and OpenCTI vulnerabilities
5. **Update**: Updates vulnerabilities with EPSS scores in batches
6. **State**: Updates connector state with last successful run

## Troubleshooting

### Common Issues

1. **No Vulnerabilities Found**
   - **Cause**: No vulnerabilities exist in OpenCTI database
   - **Solution**: Ensure CVE connector has imported vulnerabilities first
   - **Check**: Look for "Found X vulnerabilities in OpenCTI" in logs

2. **EPSS Download Failed**
   - **Cause**: Cannot access FIRST.org EPSS API
   - **Solution**: 
     - Verify network connectivity to FIRST.org
     - Check if EPSS API is available
     - Ensure no firewall blocking HTTPS requests

3. **Update Failures**
   - **Cause**: OpenCTI API errors during bulk updates
   - **Solution**: 
     - Verify OpenCTI URL and token
     - Check OpenCTI platform status
     - Reduce batch size if memory issues

4. **Missing EPSS Data**
   - **Cause**: CVE not found in EPSS dataset
   - **Solution**: This is normal - not all CVEs have EPSS scores
   - **Check**: Look for "X CVEs not found in EPSS data" in logs

### Logs and Monitoring

View connector logs:

```bash
# Monitor logs in real-time
docker-compose logs -f

# Check recent logs
docker-compose logs --tail=50

# Check specific log level
CONNECTOR_LOG_LEVEL=debug docker-compose up

# Check connector status
docker-compose ps
```

### Expected Log Messages

**Successful Update:**
```
Starting EPSS data update...
Downloaded EPSS data: 150,000 CVEs
Retrieved 25,000 vulnerabilities from OpenCTI
Matched 20,000 CVEs with EPSS scores
Updated 20,000 vulnerabilities successfully
EPSS update completed: 20,000 vulnerabilities updated
```

**No New Data:**
```
Starting EPSS data update...
Downloaded EPSS data: 150,000 CVEs
Retrieved 25,000 vulnerabilities from OpenCTI
Matched 20,000 CVEs with EPSS scores
No new EPSS data since last run
```

## Production Deployment

### Environment Configuration

For production environments, use the following recommended settings:

```bash
# Production .env configuration
OPENCTI_URL=http://opencti:8080
OPENCTI_TOKEN=your_production_token
EPSS_UPDATE_INTERVAL=PT24H
CONNECTOR_LOG_LEVEL=info
EPSS_BATCH_SIZE=100
CONNECTOR_CONFIDENCE_LEVEL=70
MARKING_TLP=TLP:CLEAR
EPSS_CACHE_CLEANUP_DAYS=3
```

### Security Considerations

1. **Token Security**: Store your OpenCTI token securely and never commit it to version control
2. **Network Security**: Ensure the connector can reach both OpenCTI and FIRST.org APIs
3. **Resource Limits**: The connector includes built-in resource limits to prevent host exhaustion
4. **Logging**: Configure appropriate log levels for production monitoring

### Monitoring and Maintenance

- Monitor connector logs for successful EPSS updates
- Check OpenCTI for updated vulnerability scores
- Monitor disk usage (connector uses tmpfs for cache)
- Set up alerts for connector failures

## CI/CD Pipeline

This connector includes a comprehensive GitHub Actions workflow that provides:

### Automated Build & Test
- **Multi-platform builds** (linux/amd64, linux/arm64)
- **Automated testing** of Docker image structure and Python dependencies
- **Integration tests** to verify all connector modules load correctly
- **Security scanning** with Grype vulnerability detection

### Security & Compliance
- **SBOM generation** for both Python application and dependencies
- **Container attestation** with provenance and SBOM
- **Vulnerability scanning** with results uploaded to GitHub Security tab
- **Automated security reports** for each build

### Release Management
- **Automatic image publishing** to GitHub Container Registry
- **Multi-tag support** (latest, version tags, branch tags)
- **Release artifacts** including SBOM files for tagged releases

The workflow runs on:
- Push to `master` branch
- Pull requests to `master` branch  
- Tagged releases (v*)
- Manual workflow dispatch

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the Apache 2.0 License - see the LICENSE file for details.

## Sources

- [FIRST.org EPSS](https://www.first.org/epss/)
- [EPSS API Documentation](https://www.first.org/epss/api)
- [OpenCTI Platform](https://www.opencti.io/)

## Support

For issues and questions:
- Create an issue in the repository
- Check the troubleshooting section
- Review OpenCTI documentation

## Changelog

### Latest Updates
- ✅ **Initial Release**: EPSS API connector for OpenCTI
- ✅ **Daily Updates**: Automatic daily EPSS score refresh
- ✅ **Bulk Processing**: Efficient updates for all vulnerabilities
- ✅ **Docker Support**: Containerized deployment with health checks
- ✅ **Error Handling**: Robust retry logic and error recovery
