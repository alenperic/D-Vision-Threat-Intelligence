#!/bin/bash

# D-Vision Platform Startup Script
# Makes the platform accessible on your network

echo "🚀 Starting D-Vision Threat Intelligence Platform"
echo "=================================================="

# Check if Docker is running
if ! docker info > /dev/null 2>&1; then
    echo "❌ Docker is not running. Please start Docker first."
    exit 1
fi

# Check if .env exists
if [ ! -f .env ]; then
    echo "📝 Creating .env file from template..."
    cp .env.example .env
    echo "✅ .env file created. You may want to edit it with your settings."
fi

# Get the current IP address
SERVER_IP=$(hostname -I | awk '{print $1}')
echo "🌐 Server IP Address: $SERVER_IP"

# Create directories if they don't exist
mkdir -p monitoring
mkdir -p services/ail-connector
mkdir -p services/intelligence-api
mkdir -p services/alert-service
mkdir -p frontend/dashboard
mkdir -p database/init

echo "🔧 Starting services..."

# Start the platform
docker-compose up -d

echo "⏳ Waiting for services to start..."
sleep 10

# Check service health
echo "🏥 Checking service health..."

check_service() {
    local name=$1
    local url=$2
    local max_attempts=30
    local attempt=1
    
    while [ $attempt -le $max_attempts ]; do
        if curl -s -f "$url" > /dev/null 2>&1; then
            echo "✅ $name is healthy"
            return 0
        fi
        echo "⏳ Waiting for $name... (attempt $attempt/$max_attempts)"
        sleep 2
        ((attempt++))
    done
    
    echo "❌ $name failed to start"
    return 1
}

# Check core services
check_service "Mock AIL" "http://localhost:8000/health"
check_service "AIL Connector" "http://localhost:8001/health"

echo ""
echo "🎯 D-Vision Platform Access URLs"
echo "================================="
echo "🔍 Mock AIL API:        http://$SERVER_IP:8000"
echo "🔌 AIL Connector:       http://$SERVER_IP:8001" 
echo "🧠 Intelligence API:    http://$SERVER_IP:8002"
echo "🚨 Alert Service:       http://$SERVER_IP:8003"
echo "🌐 Web Dashboard:       http://$SERVER_IP:3000"
echo "📊 Grafana Monitoring:  http://$SERVER_IP:3001"
echo "📈 Prometheus Metrics:  http://$SERVER_IP:9090"
echo ""
echo "💾 Database Access"
echo "=================="
echo "🐘 PostgreSQL:          $SERVER_IP:5432 (db: dvision, user: dvision)"
echo "📦 Redis:               $SERVER_IP:6379"
echo "🔍 Elasticsearch:       http://$SERVER_IP:9200"
echo ""
echo "🔧 Management Commands"
echo "======================"
echo "View logs:               docker-compose logs -f"
echo "Stop platform:           docker-compose down"
echo "Update platform:         docker-compose pull && docker-compose up -d"
echo "Check status:            docker-compose ps"
echo ""
echo "🛡️  SECURITY NOTICE"
echo "=================="
echo "⚠️  Services are exposed on all network interfaces"
echo "⚠️  For production use, configure firewall and authentication"
echo "⚠️  Default Grafana login: admin/admin"
echo ""

# Show service status
echo "📋 Service Status"
echo "================="
docker-compose ps

echo ""
echo "🎉 D-Vision Platform is ready!"
echo "Access the platform from any device on your network using the URLs above."