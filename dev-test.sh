#!/bin/bash

# EPSS API Connector - Development Testing Script

set -e

echo "🚀 EPSS API Connector - Development Testing"
echo "============================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if OpenCTI is running
check_opencti() {
    print_status "Checking if OpenCTI is running..."
    
    if curl -s http://localhost:8080/health > /dev/null 2>&1; then
        print_success "OpenCTI is running on localhost:8080"
    else
        print_error "OpenCTI is not running on localhost:8080"
        print_status "Please start OpenCTI first:"
        print_status "  cd /root/opencti-dev/opencti-docker"
        print_status "  docker-compose up -d"
        exit 1
    fi
}

# Build the connector
build_connector() {
    print_status "Building EPSS API connector..."
    
    if docker-compose -f docker-compose.dev.yml build; then
        print_success "Connector built successfully"
    else
        print_error "Failed to build connector"
        exit 1
    fi
}

# Start the connector
start_connector() {
    print_status "Starting EPSS API connector..."
    
    if docker-compose -f docker-compose.dev.yml up -d; then
        print_success "Connector started successfully"
    else
        print_error "Failed to start connector"
        exit 1
    fi
}

# Show logs
show_logs() {
    print_status "Showing connector logs (Ctrl+C to exit)..."
    docker-compose -f docker-compose.dev.yml logs -f
}

# Stop the connector
stop_connector() {
    print_status "Stopping EPSS API connector..."
    
    if docker-compose -f docker-compose.dev.yml down; then
        print_success "Connector stopped successfully"
    else
        print_error "Failed to stop connector"
    fi
}

# Clean up
cleanup() {
    print_status "Cleaning up..."
    
    # Stop and remove containers
    docker-compose -f docker-compose.dev.yml down -v
    
    # Remove built image
    docker rmi epss-api-import_epss-api-connector 2>/dev/null || true
    
    print_success "Cleanup completed"
}

# Show status
show_status() {
    print_status "Connector status:"
    docker-compose -f docker-compose.dev.yml ps
    
    echo ""
    print_status "Recent logs:"
    docker-compose -f docker-compose.dev.yml logs --tail=20
}

# Main script logic
case "${1:-help}" in
    "build")
        check_opencti
        build_connector
        ;;
    "start")
        check_opencti
        build_connector
        start_connector
        show_logs
        ;;
    "stop")
        stop_connector
        ;;
    "restart")
        stop_connector
        check_opencti
        build_connector
        start_connector
        show_logs
        ;;
    "logs")
        show_logs
        ;;
    "status")
        show_status
        ;;
    "cleanup")
        cleanup
        ;;
    "help"|*)
        echo "Usage: $0 {build|start|stop|restart|logs|status|cleanup|help}"
        echo ""
        echo "Commands:"
        echo "  build    - Build the connector Docker image"
        echo "  start    - Build and start the connector"
        echo "  stop     - Stop the connector"
        echo "  restart  - Restart the connector"
        echo "  logs     - Show connector logs"
        echo "  status   - Show connector status"
        echo "  cleanup  - Clean up containers and images"
        echo "  help     - Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0 start     # Build and start with logs"
        echo "  $0 logs      # Show logs only"
        echo "  $0 status    # Check status"
        echo "  $0 cleanup   # Clean up everything"
        ;;
esac
