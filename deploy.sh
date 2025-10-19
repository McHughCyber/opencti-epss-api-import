#!/bin/bash

# OpenCTI EPSS API Import Connector - Production Deployment Script

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}🚀 OpenCTI EPSS API Import Connector - Production Deployment${NC}"
echo "=================================================================="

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

# Check if .env file exists
check_env_file() {
    if [ ! -f ".env" ]; then
        print_warning ".env file not found. Creating from .env.example..."
        if [ -f ".env.example" ]; then
            cp .env.example .env
            print_success "Created .env file from .env.example"
            print_warning "Please edit .env file with your OpenCTI configuration before continuing"
            print_warning "Required: OPENCTI_URL and OPENCTI_TOKEN"
            exit 1
        else
            print_error ".env.example file not found. Cannot create .env file"
            exit 1
        fi
    fi
}

# Check if OpenCTI is accessible
check_opencti() {
    print_status "Checking OpenCTI connectivity..."
    
    # Source the .env file to get OPENCTI_URL
    source .env
    
    if curl -s "${OPENCTI_URL}/health" > /dev/null 2>&1; then
        print_success "OpenCTI is accessible at ${OPENCTI_URL}"
    else
        print_error "Cannot connect to OpenCTI at ${OPENCTI_URL}"
        print_warning "Please ensure OpenCTI is running and accessible"
        exit 1
    fi
}

# Deploy the connector
deploy_connector() {
    print_status "Deploying EPSS API connector..."
    
    # Pull the latest image
    print_status "Pulling latest connector image..."
    docker-compose pull
    
    # Start the connector
    print_status "Starting connector..."
    docker-compose up -d
    
    print_success "Connector deployed successfully"
}

# Show status
show_status() {
    print_status "Connector status:"
    docker-compose ps
    
    echo ""
    print_status "Recent logs:"
    docker-compose logs --tail=20
}

# Main script logic
case "${1:-deploy}" in
    "deploy")
        check_env_file
        check_opencti
        deploy_connector
        show_status
        ;;
    "status")
        show_status
        ;;
    "logs")
        print_status "Showing connector logs (Ctrl+C to exit)..."
        docker-compose logs -f
        ;;
    "stop")
        print_status "Stopping connector..."
        docker-compose down
        print_success "Connector stopped"
        ;;
    "restart")
        print_status "Restarting connector..."
        docker-compose restart
        print_success "Connector restarted"
        show_status
        ;;
    "help"|*)
        echo "Usage: $0 {deploy|status|logs|stop|restart|help}"
        echo ""
        echo "Commands:"
        echo "  deploy   - Deploy the connector (default)"
        echo "  status   - Show connector status"
        echo "  logs     - Show connector logs"
        echo "  stop     - Stop the connector"
        echo "  restart  - Restart the connector"
        echo "  help     - Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0 deploy    # Deploy the connector"
        echo "  $0 status    # Check status"
        echo "  $0 logs      # View logs"
        ;;
esac
