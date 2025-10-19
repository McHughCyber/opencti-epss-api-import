# EPSS API Connector - Development Guide

This guide explains how to set up and test the EPSS API connector for local development.

## Prerequisites

1. **OpenCTI Platform**: Must be running locally
2. **Docker & Docker Compose**: For containerized development
3. **Admin Token**: `ef606db8-014a-466b-8cae-bf7b7c273399` (for local testing)

## Quick Start

### 1. Start OpenCTI Platform

First, ensure OpenCTI is running:

```bash
cd /root/opencti-dev/opencti-docker
docker-compose up -d
```

Wait for all services to be healthy:
```bash
docker-compose ps
```

### 2. Test EPSS Connector

Use the development script for easy testing:

```bash
cd /root/opencti-dev/opencti-connectors-dev/epss-api-import

# Build and start the connector
./dev-test.sh start

# Or just build
./dev-test.sh build

# Check status
./dev-test.sh status

# View logs
./dev-test.sh logs

# Stop when done
./dev-test.sh stop
```

## Development Configuration

### Environment Variables

The connector uses `dev.env` for local development with these key settings:

- `OPENCTI_URL=http://opencti:8080` - Local OpenCTI instance
- `OPENCTI_TOKEN=ef606db8-014a-466b-8cae-bf7b7c273399` - Admin token
- `CONNECTOR_LOG_LEVEL=debug` - Detailed logging
- `EPSS_UPDATE_INTERVAL=PT1H` - Update every hour (for testing)
- `DEBUG=true` - Enable debug mode
- `DRY_RUN=false` - Actually update vulnerabilities

### Docker Compose

Two compose files are available:

- `docker-compose.yml` - Production configuration
- `docker-compose.dev.yml` - Development configuration

The development version:
- Uses local build instead of remote image
- Enables debug logging
- Reduces resource limits
- Uses development environment variables

## Testing Workflow

### 1. Initial Test

```bash
# Start OpenCTI (if not running)
cd /root/opencti-dev/opencti-docker
docker-compose up -d

# Start EPSS connector
cd /root/opencti-dev/opencti-connectors-dev/epss-api-import
./dev-test.sh start
```

### 2. Monitor Logs

The connector will:
1. Connect to OpenCTI
2. Download EPSS data from FIRST.org
3. Parse CSV data
4. Update vulnerabilities with EPSS scores

Watch for these log messages:
```
[INFO] Starting EPSS data collection...
[INFO] Downloaded EPSS data: 150,000 CVEs
[INFO] Retrieved 25,000 vulnerabilities from OpenCTI
[INFO] Updated 20,000 vulnerabilities with EPSS scores
[INFO] EPSS update completed successfully
```

### 3. Verify Updates

Check OpenCTI UI:
1. Go to `http://localhost:8080`
2. Navigate to Data → Vulnerabilities
3. Open any vulnerability
4. Look for `x_opencti_epss_score` and `x_opencti_epss_percentile` fields

### 4. Debug Issues

If something goes wrong:

```bash
# Check connector status
./dev-test.sh status

# View detailed logs
./dev-test.sh logs

# Check OpenCTI logs
cd /root/opencti-dev/opencti-docker
docker-compose logs opencti
```

## Development Commands

### Build Only
```bash
./dev-test.sh build
```

### Start with Logs
```bash
./dev-test.sh start
```

### View Logs Only
```bash
./dev-test.sh logs
```

### Check Status
```bash
./dev-test.sh status
```

### Stop Connector
```bash
./dev-test.sh stop
```

### Clean Up Everything
```bash
./dev-test.sh cleanup
```

## Troubleshooting

### Common Issues

1. **OpenCTI Not Running**
   ```
   [ERROR] OpenCTI is not running on localhost:8080
   ```
   **Solution**: Start OpenCTI first with `docker-compose up -d`

2. **Connection Refused**
   ```
   [ERROR] Failed to connect to OpenCTI
   ```
   **Solution**: Check OpenCTI is healthy: `docker-compose ps`

3. **No Vulnerabilities Found**
   ```
   [WARNING] No vulnerabilities found in OpenCTI
   ```
   **Solution**: Import some CVE data first using the CVE connector

4. **EPSS Download Failed**
   ```
   [ERROR] Failed to download EPSS data
   ```
   **Solution**: Check internet connection and FIRST.org API status

### Debug Mode

Enable debug mode for detailed logging:

```bash
# Edit dev.env
DEBUG=true
CONNECTOR_LOG_LEVEL=debug

# Restart connector
./dev-test.sh restart
```

### Dry Run Mode

Test without updating vulnerabilities:

```bash
# Edit dev.env
DRY_RUN=true

# Restart connector
./dev-test.sh restart
```

## File Structure

```
epss-api-import/
├── src/                    # Source code
├── docker-compose.yml      # Production config
├── docker-compose.dev.yml  # Development config
├── dev.env                 # Development environment
├── dev-test.sh            # Development script
└── DEVELOPMENT.md         # This file
```

## Next Steps

Once local testing is successful:

1. **Test with Real Data**: Ensure vulnerabilities exist in OpenCTI
2. **Verify EPSS Updates**: Check that scores are properly applied
3. **Performance Testing**: Test with large datasets
4. **Error Handling**: Test various failure scenarios
5. **Production Deployment**: Deploy to production environment

## Support

For issues during development:

1. Check the logs: `./dev-test.sh logs`
2. Verify OpenCTI status: `docker-compose ps`
3. Check network connectivity to FIRST.org
4. Review the main README.md for detailed documentation
