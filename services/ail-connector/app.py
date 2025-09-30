#!/usr/bin/env python3
"""
D-Vision AIL Connector Service

This service connects to AIL (Analysis Information Leak) framework
and continuously ingests threat intelligence data into D-Vision platform.

Key responsibilities:
- Fetch data from AIL feeds
- Normalize and enrich data
- Store in D-Vision database
- Handle rate limiting and error recovery
- Provide metrics and monitoring
"""

import os
import asyncio
import json
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import uuid
from contextlib import asynccontextmanager

import structlog
import httpx
import asyncpg
import redis.asyncio as redis
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, Gauge, start_http_server
import elasticsearch

# Setup logging
logger = structlog.get_logger()

# Metrics
ingestion_requests = Counter('ail_ingestion_requests_total', 'Total AIL ingestion requests', ['feed', 'status'])
ingestion_latency = Histogram('ail_ingestion_duration_seconds', 'AIL ingestion latency', ['feed'])
records_processed = Counter('ail_records_processed_total', 'Total records processed', ['feed', 'status'])
active_sources = Gauge('ail_active_sources', 'Number of active AIL sources')
last_sync_timestamp = Gauge('ail_last_sync_timestamp', 'Last successful sync timestamp', ['source'])

# Configuration
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://dvision:password@postgres:5432/dvision")
REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379")
ELASTICSEARCH_URL = os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")
AIL_BASE_URL = os.getenv("AIL_BASE_URL", "http://mock-ail:8000")
SYNC_INTERVAL = int(os.getenv("SYNC_INTERVAL", "300"))  # 5 minutes default

# Global connections
db_pool = None
redis_client = None
es_client = None
http_client = None

class ThreatIntelligenceRecord(BaseModel):
    """Normalized threat intelligence record."""
    external_id: str
    threat_type: str
    severity: str
    title: str
    description: Optional[str] = None
    source: str
    discovered_at: datetime
    domains: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    email_addresses: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    file_hashes: List[str] = Field(default_factory=list)
    cve_ids: List[str] = Field(default_factory=list)
    confidence_score: Optional[float] = None
    risk_score: Optional[float] = None
    tags: List[str] = Field(default_factory=list)
    raw_data: Dict[str, Any]

class DataSourceStatus(BaseModel):
    """Data source status model."""
    name: str
    last_sync: Optional[datetime]
    total_records: int
    records_today: int
    error_count: int
    is_active: bool

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifespan."""
    # Startup
    global db_pool, redis_client, es_client, http_client
    
    # Initialize connections
    db_pool = await asyncpg.create_pool(DATABASE_URL, min_size=5, max_size=20)
    redis_client = await redis.from_url(REDIS_URL)
    es_client = elasticsearch.AsyncElasticsearch([ELASTICSEARCH_URL])
    http_client = httpx.AsyncClient(timeout=30.0)
    
    # Start Prometheus metrics server
    start_http_server(9001)
    
    # Start background sync task
    sync_task = asyncio.create_task(continuous_sync())
    
    logger.info("AIL Connector Service started")
    
    yield
    
    # Shutdown
    sync_task.cancel()
    
    if db_pool:
        await db_pool.close()
    if redis_client:
        await redis_client.close()
    if es_client:
        await es_client.close()
    if http_client:
        await http_client.aclose()
    
    logger.info("AIL Connector Service shutdown")

app = FastAPI(
    title="D-Vision AIL Connector",
    description="Connects to AIL framework and ingests threat intelligence data",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AILDataNormalizer:
    """Normalizes data from AIL format to D-Vision format."""
    
    @staticmethod
    def normalize_record(ail_data: Dict[str, Any]) -> ThreatIntelligenceRecord:
        """Convert AIL data to standardized format."""
        
        # Extract basic fields
        external_id = ail_data.get("id", str(uuid.uuid4()))
        threat_type = ail_data.get("type", "unknown")
        severity = ail_data.get("severity", "medium")
        source = ail_data.get("source", "ail")
        
        # Generate title and description
        title = AILDataNormalizer._generate_title(ail_data)
        description = AILDataNormalizer._generate_description(ail_data)
        
        # Parse timestamp
        discovered_at = datetime.now()
        if "discovered_date" in ail_data:
            try:
                discovered_at = datetime.fromisoformat(ail_data["discovered_date"].replace("Z", "+00:00"))
            except:
                pass
        
        # Extract structured data
        domains = AILDataNormalizer._extract_domains(ail_data)
        urls = AILDataNormalizer._extract_urls(ail_data)
        emails = AILDataNormalizer._extract_emails(ail_data)
        ips = AILDataNormalizer._extract_ips(ail_data)
        hashes = AILDataNormalizer._extract_hashes(ail_data)
        cves = AILDataNormalizer._extract_cves(ail_data)
        
        # Calculate scores
        confidence_score = AILDataNormalizer._calculate_confidence(ail_data)
        risk_score = AILDataNormalizer._calculate_risk(ail_data)
        
        # Generate tags
        tags = AILDataNormalizer._generate_tags(ail_data)
        
        return ThreatIntelligenceRecord(
            external_id=external_id,
            threat_type=threat_type,
            severity=severity,
            title=title,
            description=description,
            source=source,
            discovered_at=discovered_at,
            domains=domains,
            urls=urls,
            email_addresses=emails,
            ip_addresses=ips,
            file_hashes=hashes,
            cve_ids=cves,
            confidence_score=confidence_score,
            risk_score=risk_score,
            tags=tags,
            raw_data=ail_data
        )
    
    @staticmethod
    def _generate_title(data: Dict[str, Any]) -> str:
        """Generate a human-readable title."""
        threat_type = data.get("type", "threat")
        
        if threat_type == "credential_leak":
            email = data.get("email", "unknown")
            breach = data.get("breach_name", "data breach")
            return f"Leaked credentials for {email} in {breach}"
        
        elif threat_type == "malware_url":
            url = data.get("url", "unknown URL")
            family = data.get("malware_family", "malware")
            return f"{family} hosted at {url}"
        
        elif threat_type == "phishing_site":
            target = data.get("target_brand", "unknown brand")
            url = data.get("url", "unknown URL")
            return f"Phishing site targeting {target} at {url}"
        
        elif threat_type == "cve_mention":
            cve_id = data.get("cve_id", "unknown CVE")
            product = data.get("product", "unknown product")
            return f"{cve_id} vulnerability in {product}"
        
        elif threat_type == "data_breach":
            company = data.get("company", "unknown company")
            records = data.get("records_affected", 0)
            return f"Data breach at {company} affecting {records:,} records"
        
        elif threat_type == "dark_web_mention":
            marketplace = data.get("marketplace", "dark web")
            mention_type = data.get("mention_type", "mention")
            return f"{mention_type} on {marketplace}"
        
        elif threat_type == "social_media_leak":
            platform = data.get("platform", "social media")
            leak_type = data.get("leak_type", "data leak")
            return f"{leak_type} on {platform}"
        
        else:
            return f"Threat intelligence: {threat_type}"
    
    @staticmethod
    def _generate_description(data: Dict[str, Any]) -> str:
        """Generate a detailed description."""
        threat_type = data.get("type", "threat")
        base_desc = f"Threat intelligence of type {threat_type} from {data.get('source', 'unknown source')}"
        
        details = []
        
        if "severity" in data:
            details.append(f"Severity: {data['severity']}")
        
        if "discovered_date" in data:
            details.append(f"Discovered: {data['discovered_date']}")
        
        # Add type-specific details
        if threat_type == "credential_leak" and "breach_name" in data:
            details.append(f"Breach: {data['breach_name']}")
        
        elif threat_type == "malware_url" and "malware_family" in data:
            details.append(f"Malware family: {data['malware_family']}")
        
        elif threat_type == "cve_mention" and "cvss_score" in data:
            details.append(f"CVSS Score: {data['cvss_score']}")
        
        if details:
            return base_desc + ". " + ". ".join(details) + "."
        
        return base_desc + "."
    
    @staticmethod
    def _extract_domains(data: Dict[str, Any]) -> List[str]:
        """Extract domain names from the data."""
        domains = set()
        
        # Direct domain field
        if "domain" in data:
            domains.add(data["domain"])
        
        # Extract from URLs
        if "url" in data:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(data["url"])
                if parsed.netloc:
                    domains.add(parsed.netloc)
            except:
                pass
        
        # Additional domain fields
        for field in ["target_domain", "hosting_domain", "related_domains"]:
            if field in data:
                if isinstance(data[field], list):
                    domains.update(data[field])
                else:
                    domains.add(str(data[field]))
        
        return list(domains)
    
    @staticmethod
    def _extract_urls(data: Dict[str, Any]) -> List[str]:
        """Extract URLs from the data."""
        urls = set()
        
        if "url" in data:
            urls.add(data["url"])
        
        if "urls" in data and isinstance(data["urls"], list):
            urls.update(data["urls"])
        
        # Extract URLs from additional data
        additional = data.get("additional_data", {})
        for key, value in additional.items():
            if "url" in key.lower() and isinstance(value, str):
                urls.add(value)
        
        return list(urls)
    
    @staticmethod
    def _extract_emails(data: Dict[str, Any]) -> List[str]:
        """Extract email addresses from the data."""
        emails = set()
        
        if "email" in data:
            emails.add(data["email"])
        
        if "emails" in data and isinstance(data["emails"], list):
            emails.update(data["emails"])
        
        # Extract from additional data
        additional = data.get("additional_data", {})
        for key, value in additional.items():
            if "email" in key.lower() and isinstance(value, str):
                emails.add(value)
        
        return list(emails)
    
    @staticmethod
    def _extract_ips(data: Dict[str, Any]) -> List[str]:
        """Extract IP addresses from the data."""
        ips = set()
        
        # Direct IP fields
        for field in ["ip_address", "ip", "server_ip"]:
            if field in data:
                ips.add(data[field])
        
        # C2 servers
        additional = data.get("additional_data", {})
        if "c2_servers" in additional and isinstance(additional["c2_servers"], list):
            ips.update(additional["c2_servers"])
        
        return list(ips)
    
    @staticmethod
    def _extract_hashes(data: Dict[str, Any]) -> List[str]:
        """Extract file hashes from the data."""
        hashes = set()
        
        # Direct hash fields
        for field in ["file_hash", "hash", "md5", "sha1", "sha256"]:
            if field in data:
                hashes.add(data[field])
        
        return list(hashes)
    
    @staticmethod
    def _extract_cves(data: Dict[str, Any]) -> List[str]:
        """Extract CVE IDs from the data."""
        cves = set()
        
        if "cve_id" in data:
            cves.add(data["cve_id"])
        
        if "cves" in data and isinstance(data["cves"], list):
            cves.update(data["cves"])
        
        return list(cves)
    
    @staticmethod
    def _calculate_confidence(data: Dict[str, Any]) -> float:
        """Calculate confidence score based on data quality."""
        score = 50.0  # Base score
        
        # Increase confidence for verified data
        if data.get("verified"):
            score += 30
        
        # Increase for multiple sources
        if data.get("source_count", 1) > 1:
            score += 10
        
        # Decrease for older data
        if "discovered_date" in data:
            try:
                discovered = datetime.fromisoformat(data["discovered_date"].replace("Z", "+00:00"))
                age_days = (datetime.now() - discovered).days
                if age_days > 30:
                    score -= min(20, age_days - 30)
            except:
                pass
        
        return max(0, min(100, score))
    
    @staticmethod
    def _calculate_risk(data: Dict[str, Any]) -> float:
        """Calculate risk score based on threat characteristics."""
        severity_scores = {
            "low": 25,
            "medium": 50,
            "high": 75,
            "critical": 90
        }
        
        base_score = severity_scores.get(data.get("severity", "medium"), 50)
        
        # Adjust based on threat type
        threat_type = data.get("type", "")
        if threat_type in ["malware_url", "phishing_site"]:
            base_score += 10
        elif threat_type == "cve_mention":
            cvss = data.get("cvss_score", 5.0)
            base_score = cvss * 10  # CVSS is 0-10, convert to 0-100
        
        return max(0, min(100, base_score))
    
    @staticmethod
    def _generate_tags(data: Dict[str, Any]) -> List[str]:
        """Generate tags based on data characteristics."""
        tags = set()
        
        # Add threat type
        tags.add(data.get("type", "unknown"))
        
        # Add severity
        tags.add(f"severity:{data.get('severity', 'medium')}")
        
        # Add source
        tags.add(f"source:{data.get('source', 'unknown')}")
        
        # Add specific tags based on type
        threat_type = data.get("type", "")
        
        if threat_type == "malware_url" and "malware_family" in data:
            tags.add(f"malware:{data['malware_family'].lower()}")
        
        elif threat_type == "phishing_site" and "target_brand" in data:
            tags.add(f"target:{data['target_brand'].lower()}")
        
        elif threat_type == "cve_mention":
            if "product" in data:
                tags.add(f"product:{data['product'].lower()}")
            if data.get("exploit_available"):
                tags.add("exploit:available")
        
        elif threat_type == "data_breach" and "industry" in data:
            tags.add(f"industry:{data['industry'].lower()}")
        
        return list(tags)

async def fetch_ail_feed_data(feed_name: str, limit: int = 100) -> List[Dict[str, Any]]:
    """Fetch data from AIL feed."""
    try:
        url = f"{AIL_BASE_URL}/feeds/{feed_name}"
        params = {"limit": limit}
        
        response = await http_client.get(url, params=params)
        response.raise_for_status()
        
        data = response.json()
        return data.get("data", [])
        
    except Exception as e:
        logger.error("Failed to fetch AIL feed data", feed=feed_name, error=str(e))
        raise

async def store_threat_intelligence(record: ThreatIntelligenceRecord) -> bool:
    """Store threat intelligence record in database."""
    try:
        query = """
        INSERT INTO threat_intelligence (
            external_id, threat_type, severity, title, description, source,
            discovered_at, domains, urls, email_addresses, ip_addresses,
            file_hashes, cve_ids, confidence_score, risk_score, tags, raw_data
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
        ON CONFLICT (external_id) DO UPDATE SET
            threat_type = EXCLUDED.threat_type,
            severity = EXCLUDED.severity,
            title = EXCLUDED.title,
            description = EXCLUDED.description,
            last_updated = CURRENT_TIMESTAMP,
            domains = EXCLUDED.domains,
            urls = EXCLUDED.urls,
            email_addresses = EXCLUDED.email_addresses,
            ip_addresses = EXCLUDED.ip_addresses,
            file_hashes = EXCLUDED.file_hashes,
            cve_ids = EXCLUDED.cve_ids,
            confidence_score = EXCLUDED.confidence_score,
            risk_score = EXCLUDED.risk_score,
            tags = EXCLUDED.tags,
            raw_data = EXCLUDED.raw_data
        """
        
        async with db_pool.acquire() as conn:
            await conn.execute(
                query,
                record.external_id,
                record.threat_type,
                record.severity,
                record.title,
                record.description,
                record.source,
                record.discovered_at,
                record.domains,
                record.urls,
                record.email_addresses,
                record.ip_addresses,
                record.file_hashes,
                record.cve_ids,
                record.confidence_score,
                record.risk_score,
                record.tags,
                json.dumps(record.raw_data)
            )
        
        # Index in Elasticsearch
        await index_in_elasticsearch(record)
        
        return True
        
    except Exception as e:
        logger.error("Failed to store threat intelligence", external_id=record.external_id, error=str(e))
        return False

async def index_in_elasticsearch(record: ThreatIntelligenceRecord):
    """Index threat intelligence record in Elasticsearch."""
    try:
        doc = {
            "external_id": record.external_id,
            "threat_type": record.threat_type,
            "severity": record.severity,
            "title": record.title,
            "description": record.description,
            "source": record.source,
            "discovered_at": record.discovered_at.isoformat(),
            "domains": record.domains,
            "urls": record.urls,
            "email_addresses": record.email_addresses,
            "ip_addresses": record.ip_addresses,
            "file_hashes": record.file_hashes,
            "cve_ids": record.cve_ids,
            "confidence_score": record.confidence_score,
            "risk_score": record.risk_score,
            "tags": record.tags,
            "indexed_at": datetime.now().isoformat()
        }
        
        await es_client.index(
            index="threat-intelligence",
            id=record.external_id,
            document=doc
        )
        
    except Exception as e:
        logger.error("Failed to index in Elasticsearch", external_id=record.external_id, error=str(e))

async def sync_ail_feed(feed_name: str) -> Dict[str, Any]:
    """Sync a single AIL feed."""
    start_time = datetime.now()
    
    try:
        with ingestion_latency.labels(feed=feed_name).time():
            # Fetch data from AIL
            ail_data = await fetch_ail_feed_data(feed_name, limit=1000)
            
            processed_count = 0
            error_count = 0
            
            # Process each record
            for ail_record in ail_data:
                try:
                    # Normalize the data
                    normalized_record = AILDataNormalizer.normalize_record(ail_record)
                    
                    # Store in database
                    success = await store_threat_intelligence(normalized_record)
                    
                    if success:
                        processed_count += 1
                        records_processed.labels(feed=feed_name, status="success").inc()
                    else:
                        error_count += 1
                        records_processed.labels(feed=feed_name, status="error").inc()
                        
                except Exception as e:
                    error_count += 1
                    records_processed.labels(feed=feed_name, status="error").inc()
                    logger.error("Failed to process record", feed=feed_name, error=str(e))
            
            # Update source statistics
            await update_source_stats(feed_name, processed_count, error_count)
            
            # Update metrics
            last_sync_timestamp.labels(source=feed_name).set(datetime.now().timestamp())
            ingestion_requests.labels(feed=feed_name, status="success").inc()
            
            duration = (datetime.now() - start_time).total_seconds()
            
            logger.info(
                "Feed sync completed",
                feed=feed_name,
                processed=processed_count,
                errors=error_count,
                duration=duration
            )
            
            return {
                "feed": feed_name,
                "processed": processed_count,
                "errors": error_count,
                "duration": duration,
                "status": "success"
            }
            
    except Exception as e:
        ingestion_requests.labels(feed=feed_name, status="error").inc()
        logger.error("Feed sync failed", feed=feed_name, error=str(e))
        
        return {
            "feed": feed_name,
            "processed": 0,
            "errors": 1,
            "duration": (datetime.now() - start_time).total_seconds(),
            "status": "error",
            "error": str(e)
        }

async def update_source_stats(source_name: str, processed_count: int, error_count: int):
    """Update data source statistics."""
    try:
        query = """
        UPDATE data_sources SET
            last_sync = CURRENT_TIMESTAMP,
            total_records = total_records + $2,
            records_today = CASE 
                WHEN DATE(last_sync) = CURRENT_DATE THEN records_today + $2
                ELSE $2
            END,
            error_count = error_count + $3,
            updated_at = CURRENT_TIMESTAMP
        WHERE name = $1
        """
        
        async with db_pool.acquire() as conn:
            await conn.execute(query, source_name, processed_count, error_count)
            
    except Exception as e:
        logger.error("Failed to update source stats", source=source_name, error=str(e))

async def continuous_sync():
    """Continuously sync all AIL feeds."""
    logger.info("Starting continuous sync task")
    
    # Available feeds
    feeds = ["credentials", "malware", "phishing", "cve", "breaches", "darkweb", "social"]
    
    while True:
        try:
            # Sync all feeds
            tasks = [sync_ail_feed(feed) for feed in feeds]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Log results
            successful_syncs = sum(1 for r in results if isinstance(r, dict) and r.get("status") == "success")
            logger.info(f"Sync cycle completed: {successful_syncs}/{len(feeds)} feeds successful")
            
            # Update active sources metric
            active_sources.set(successful_syncs)
            
        except Exception as e:
            logger.error("Sync cycle failed", error=str(e))
        
        # Wait before next sync
        await asyncio.sleep(SYNC_INTERVAL)

@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "service": "D-Vision AIL Connector",
        "version": "1.0.0",
        "description": "Connects to AIL framework and ingests threat intelligence data",
        "ail_url": AIL_BASE_URL,
        "sync_interval": SYNC_INTERVAL
    }

@app.post("/sync/{feed_name}")
async def manual_sync_feed(feed_name: str, background_tasks: BackgroundTasks):
    """Manually trigger sync for a specific feed."""
    background_tasks.add_task(sync_ail_feed, feed_name)
    
    return {
        "message": f"Sync triggered for feed: {feed_name}",
        "feed": feed_name,
        "status": "triggered"
    }

@app.post("/sync/all")
async def manual_sync_all(background_tasks: BackgroundTasks):
    """Manually trigger sync for all feeds."""
    feeds = ["credentials", "malware", "phishing", "cve", "breaches", "darkweb", "social"]
    
    for feed in feeds:
        background_tasks.add_task(sync_ail_feed, feed)
    
    return {
        "message": "Sync triggered for all feeds",
        "feeds": feeds,
        "status": "triggered"
    }

@app.get("/sources")
async def get_data_sources():
    """Get information about all data sources."""
    try:
        query = """
        SELECT name, description, source_type, is_active, last_sync,
               total_records, records_today, error_count
        FROM data_sources
        ORDER BY name
        """
        
        async with db_pool.acquire() as conn:
            rows = await conn.fetch(query)
        
        sources = []
        for row in rows:
            sources.append(DataSourceStatus(
                name=row["name"],
                last_sync=row["last_sync"],
                total_records=row["total_records"],
                records_today=row["records_today"],
                error_count=row["error_count"],
                is_active=row["is_active"]
            ))
        
        return {"sources": sources}
        
    except Exception as e:
        logger.error("Failed to get data sources", error=str(e))
        raise HTTPException(status_code=500, detail="Failed to get data sources")

@app.get("/stats")
async def get_ingestion_stats():
    """Get ingestion statistics."""
    try:
        # Get database stats
        query = """
        SELECT 
            COUNT(*) as total_records,
            COUNT(CASE WHEN discovered_at >= CURRENT_DATE THEN 1 END) as today_records,
            COUNT(CASE WHEN discovered_at >= CURRENT_DATE - INTERVAL '7 days' THEN 1 END) as week_records,
            threat_type,
            COUNT(*) as type_count
        FROM threat_intelligence
        GROUP BY ROLLUP(threat_type)
        ORDER BY threat_type NULLS FIRST
        """
        
        async with db_pool.acquire() as conn:
            rows = await conn.fetch(query)
        
        # Process results
        stats = {
            "total_records": 0,
            "today_records": 0,
            "week_records": 0,
            "by_type": {}
        }
        
        for row in rows:
            if row["threat_type"] is None:  # This is the total row
                stats["total_records"] = row["total_records"]
                stats["today_records"] = row["today_records"]
                stats["week_records"] = row["week_records"]
            else:
                stats["by_type"][row["threat_type"]] = row["type_count"]
        
        return stats
        
    except Exception as e:
        logger.error("Failed to get ingestion stats", error=str(e))
        raise HTTPException(status_code=500, detail="Failed to get ingestion stats")

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    try:
        # Check database connection
        async with db_pool.acquire() as conn:
            await conn.execute("SELECT 1")
        
        # Check Redis connection
        await redis_client.ping()
        
        # Check Elasticsearch connection
        await es_client.ping()
        
        # Check AIL connection
        response = await http_client.get(f"{AIL_BASE_URL}/health", timeout=5.0)
        ail_healthy = response.status_code == 200
        
        return {
            "status": "healthy",
            "service": "ail-connector",
            "version": "1.0.0",
            "connections": {
                "database": "ok",
                "redis": "ok",
                "elasticsearch": "ok",
                "ail": "ok" if ail_healthy else "error"
            }
        }
        
    except Exception as e:
        logger.error("Health check failed", error=str(e))
        raise HTTPException(status_code=503, detail="Service unhealthy")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)