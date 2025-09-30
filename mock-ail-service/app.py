#!/usr/bin/env python3
"""
Mock AIL Service

This service simulates the AIL (Analysis Information Leak) framework
for testing D-Vision threat intelligence platform. It generates realistic
threat intelligence data including:

- Leaked credentials
- Malware URLs
- Phishing sites
- Data breaches
- CVE information
- Dark web mentions
- Telegram/Discord leaks
"""

import os
import json
import random
import hashlib
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
import asyncio
import secrets

from fastapi import FastAPI, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
import structlog

# Setup logging
logger = structlog.get_logger()

app = FastAPI(
    title="Mock AIL Service",
    description="Simulates AIL framework data feeds for D-Vision testing",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mock data generators
class MockDataGenerator:
    """Generates realistic threat intelligence data."""
    
    def __init__(self):
        self.domains = [
            "badsite.com", "phishing-bank.net", "malware-host.org",
            "data-stealer.info", "fake-payment.biz", "scam-crypto.io",
            "leaked-db.onion", "hacker-forum.net", "stolen-cards.dark"
        ]
        
        self.companies = [
            "TechCorp", "DataSystems", "SecureBank", "CloudServices",
            "FinanceGroup", "HealthcarePlus", "RetailChain", "EduPortal"
        ]
        
        self.malware_families = [
            "Emotet", "TrickBot", "Qakbot", "Cobalt Strike", "Ransomware",
            "InfoStealer", "Banking Trojan", "Keylogger", "RAT", "Backdoor"
        ]
        
        self.cve_categories = [
            "Remote Code Execution", "SQL Injection", "Cross-Site Scripting",
            "Buffer Overflow", "Privilege Escalation", "Authentication Bypass",
            "Directory Traversal", "Denial of Service"
        ]
        
        self.leak_types = [
            "Database Dump", "Email Lists", "Credentials", "Personal Info",
            "Financial Data", "Medical Records", "Source Code", "API Keys"
        ]

    def generate_leaked_credential(self) -> Dict[str, Any]:
        """Generate realistic leaked credential data."""
        domains = ["gmail.com", "yahoo.com", "hotmail.com", "company.com", "org.net"]
        
        username = f"user{random.randint(1000, 9999)}"
        domain = random.choice(domains)
        email = f"{username}@{domain}"
        
        return {
            "id": str(uuid.uuid4()),
            "type": "credential_leak",
            "source": random.choice(["pastebin", "dark_web", "breach_db", "telegram"]),
            "email": email,
            "username": username,
            "password_hash": hashlib.sha256(f"password{random.randint(1,999)}".encode()).hexdigest()[:16],
            "domain": random.choice(self.domains),
            "breach_name": f"{random.choice(self.companies)} Breach",
            "leak_date": (datetime.now() - timedelta(days=random.randint(1, 365))).isoformat(),
            "discovered_date": datetime.now().isoformat(),
            "severity": random.choice(["low", "medium", "high", "critical"]),
            "verified": random.choice([True, False]),
            "additional_data": {
                "ip_address": f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                "country": random.choice(["US", "RU", "CN", "DE", "FR", "BR"]),
                "phone": f"+1-555-{random.randint(100,999)}-{random.randint(1000,9999)}"
            }
        }

    def generate_malware_url(self) -> Dict[str, Any]:
        """Generate malware hosting URL data."""
        paths = ["/download.exe", "/update.zip", "/document.pdf", "/invoice.doc", "/crypto.bin"]
        
        domain = random.choice(self.domains)
        path = random.choice(paths)
        url = f"http://{domain}{path}"
        
        return {
            "id": str(uuid.uuid4()),
            "type": "malware_url",
            "source": random.choice(["honeypot", "sandbox", "threat_feed", "manual_report"]),
            "url": url,
            "domain": domain,
            "malware_family": random.choice(self.malware_families),
            "file_hash": hashlib.sha256(f"malware{random.randint(1,9999)}".encode()).hexdigest(),
            "file_type": random.choice(["exe", "zip", "pdf", "doc", "bin"]),
            "discovered_date": datetime.now().isoformat(),
            "last_seen": datetime.now().isoformat(),
            "status": random.choice(["active", "inactive", "sinkholed"]),
            "severity": random.choice(["medium", "high", "critical"]),
            "threat_score": random.randint(60, 100),
            "additional_data": {
                "file_size": random.randint(1024, 1048576),
                "c2_servers": [f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(random.randint(1,3))],
                "campaign_id": f"campaign_{random.randint(1000,9999)}"
            }
        }

    def generate_phishing_site(self) -> Dict[str, Any]:
        """Generate phishing website data."""
        targets = ["bank", "paypal", "amazon", "microsoft", "google", "apple"]
        target = random.choice(targets)
        
        fake_domains = [
            f"{target}-secure.com",
            f"{target}security.net",
            f"verify-{target}.org",
            f"{target}login.info"
        ]
        
        return {
            "id": str(uuid.uuid4()),
            "type": "phishing_site",
            "source": random.choice(["url_scanner", "user_report", "threat_feed"]),
            "url": f"https://{random.choice(fake_domains)}",
            "target_brand": target,
            "phishing_type": random.choice(["credential_harvest", "malware_drop", "payment_fraud"]),
            "discovered_date": datetime.now().isoformat(),
            "status": random.choice(["active", "taken_down", "parked"]),
            "similarity_score": random.randint(70, 95),
            "severity": random.choice(["medium", "high"]),
            "additional_data": {
                "ssl_cert": random.choice([True, False]),
                "hosting_provider": random.choice(["CloudFlare", "AWS", "Unknown", "Bulletproof"]),
                "reported_victims": random.randint(0, 500)
            }
        }

    def generate_cve_mention(self) -> Dict[str, Any]:
        """Generate CVE vulnerability mention."""
        cve_id = f"CVE-{random.randint(2020, 2024)}-{random.randint(1000, 9999)}"
        
        return {
            "id": str(uuid.uuid4()),
            "type": "cve_mention",
            "source": random.choice(["security_blog", "researcher_twitter", "dark_web", "exploit_db"]),
            "cve_id": cve_id,
            "product": random.choice(["Windows", "Linux", "Apache", "MySQL", "WordPress", "Chrome"]),
            "vendor": random.choice(["Microsoft", "Linux Foundation", "Apache", "Oracle", "WordPress", "Google"]),
            "category": random.choice(self.cve_categories),
            "cvss_score": round(random.uniform(4.0, 10.0), 1),
            "discovered_date": datetime.now().isoformat(),
            "exploit_available": random.choice([True, False]),
            "weaponized": random.choice([True, False]),
            "severity": "critical" if random.uniform(0, 10) > 7.0 else random.choice(["low", "medium", "high"]),
            "additional_data": {
                "affected_versions": [f"v{random.randint(1,10)}.{random.randint(0,9)}" for _ in range(random.randint(1,3))],
                "patch_available": random.choice([True, False]),
                "exploit_complexity": random.choice(["low", "medium", "high"])
            }
        }

    def generate_data_breach(self) -> Dict[str, Any]:
        """Generate data breach information."""
        company = random.choice(self.companies)
        
        return {
            "id": str(uuid.uuid4()),
            "type": "data_breach",
            "source": random.choice(["security_researcher", "company_disclosure", "dark_web", "news_report"]),
            "company": company,
            "industry": random.choice(["Technology", "Finance", "Healthcare", "Retail", "Education"]),
            "breach_type": random.choice(self.leak_types),
            "records_affected": random.randint(1000, 10000000),
            "breach_date": (datetime.now() - timedelta(days=random.randint(1, 180))).isoformat(),
            "disclosed_date": datetime.now().isoformat(),
            "severity": random.choice(["medium", "high", "critical"]),
            "data_types": random.sample(["emails", "passwords", "names", "addresses", "phone_numbers", "ssn", "credit_cards"], random.randint(2, 5)),
            "additional_data": {
                "attack_vector": random.choice(["SQL Injection", "Ransomware", "Insider Threat", "Phishing", "Misconfiguration"]),
                "regulatory_notification": random.choice([True, False]),
                "estimated_cost": random.randint(100000, 50000000)
            }
        }

    def generate_dark_web_mention(self) -> Dict[str, Any]:
        """Generate dark web marketplace/forum mention."""
        return {
            "id": str(uuid.uuid4()),
            "type": "dark_web_mention",
            "source": "dark_web_crawler",
            "marketplace": random.choice(["AlphaBay2", "DarkMarket", "WhiteHouse", "ToRReZ", "HiddenForum"]),
            "mention_type": random.choice(["credential_sale", "malware_sale", "service_offer", "data_dump"]),
            "price": f"{random.randint(10, 5000)} USD",
            "cryptocurrency": random.choice(["Bitcoin", "Monero", "Ethereum"]),
            "seller_reputation": random.randint(1, 100),
            "discovered_date": datetime.now().isoformat(),
            "severity": random.choice(["low", "medium", "high"]),
            "related_company": random.choice(self.companies) if random.choice([True, False]) else None,
            "additional_data": {
                "post_views": random.randint(10, 1000),
                "seller_id": f"seller_{random.randint(1000, 9999)}",
                "listing_duration": random.randint(1, 30)
            }
        }

    def generate_social_media_leak(self) -> Dict[str, Any]:
        """Generate social media leak (Telegram/Discord)."""
        platforms = ["telegram", "discord", "twitter", "reddit"]
        platform = random.choice(platforms)
        
        return {
            "id": str(uuid.uuid4()),
            "type": "social_media_leak",
            "source": f"{platform}_monitor",
            "platform": platform,
            "channel_name": f"leak_channel_{random.randint(100, 999)}",
            "leak_type": random.choice(self.leak_types),
            "message_content": "Sensitive data detected in message content",
            "discovered_date": datetime.now().isoformat(),
            "severity": random.choice(["low", "medium", "high"]),
            "engagement": {
                "views": random.randint(10, 10000),
                "shares": random.randint(0, 100),
                "comments": random.randint(0, 50)
            },
            "additional_data": {
                "language": random.choice(["en", "ru", "cn", "es", "fr"]),
                "user_count": random.randint(100, 50000),
                "verified_leak": random.choice([True, False])
            }
        }

# Global data store
threat_data_store = []
data_generator = MockDataGenerator()

@dataclass
class AILFeed:
    """Represents an AIL data feed."""
    name: str
    description: str
    data_types: List[str]
    update_frequency: str
    last_updated: datetime

# Available feeds
AVAILABLE_FEEDS = {
    "credentials": AILFeed(
        name="Leaked Credentials",
        description="Credentials found in breaches and leaks",
        data_types=["email", "username", "password_hash"],
        update_frequency="real-time",
        last_updated=datetime.now()
    ),
    "malware": AILFeed(
        name="Malware URLs",
        description="URLs hosting malicious content",
        data_types=["url", "malware_family", "file_hash"],
        update_frequency="hourly",
        last_updated=datetime.now()
    ),
    "phishing": AILFeed(
        name="Phishing Sites",
        description="Phishing and fraudulent websites",
        data_types=["url", "target_brand", "similarity_score"],
        update_frequency="real-time",
        last_updated=datetime.now()
    ),
    "cve": AILFeed(
        name="CVE Mentions",
        description="Vulnerability discussions and exploits",
        data_types=["cve_id", "cvss_score", "exploit_available"],
        update_frequency="daily",
        last_updated=datetime.now()
    ),
    "breaches": AILFeed(
        name="Data Breaches",
        description="Data breach reports and disclosures",
        data_types=["company", "records_affected", "data_types"],
        update_frequency="daily",
        last_updated=datetime.now()
    ),
    "darkweb": AILFeed(
        name="Dark Web",
        description="Dark web marketplace and forum monitoring",
        data_types=["marketplace", "mention_type", "price"],
        update_frequency="hourly",
        last_updated=datetime.now()
    ),
    "social": AILFeed(
        name="Social Media",
        description="Social media platform leak monitoring",
        data_types=["platform", "channel_name", "leak_type"],
        update_frequency="real-time",
        last_updated=datetime.now()
    )
}

def generate_sample_data(count: int = 100):
    """Generate sample threat intelligence data."""
    global threat_data_store
    
    generators = [
        data_generator.generate_leaked_credential,
        data_generator.generate_malware_url,
        data_generator.generate_phishing_site,
        data_generator.generate_cve_mention,
        data_generator.generate_data_breach,
        data_generator.generate_dark_web_mention,
        data_generator.generate_social_media_leak
    ]
    
    for _ in range(count):
        generator = random.choice(generators)
        data = generator()
        threat_data_store.append(data)
    
    logger.info(f"Generated {count} sample threat intelligence records")

@app.on_event("startup")
async def startup():
    """Initialize the mock service with sample data."""
    logger.info("Starting Mock AIL Service")
    generate_sample_data(500)  # Generate 500 sample records
    
    # Start background task to continuously generate new data
    asyncio.create_task(continuous_data_generation())

async def continuous_data_generation():
    """Continuously generate new threat intelligence data."""
    while True:
        await asyncio.sleep(30)  # Generate new data every 30 seconds
        
        # Add 5-10 new records
        generators = [
            data_generator.generate_leaked_credential,
            data_generator.generate_malware_url,
            data_generator.generate_phishing_site,
            data_generator.generate_cve_mention,
            data_generator.generate_data_breach,
            data_generator.generate_dark_web_mention,
            data_generator.generate_social_media_leak
        ]
        
        for _ in range(random.randint(5, 10)):
            generator = random.choice(generators)
            data = generator()
            threat_data_store.append(data)
        
        # Keep only the last 10000 records to prevent memory issues
        if len(threat_data_store) > 10000:
            threat_data_store = threat_data_store[-10000:]

@app.get("/")
async def root():
    """Root endpoint with service information."""
    return {
        "service": "Mock AIL Service",
        "version": "1.0.0",
        "description": "Simulates AIL framework for D-Vision testing",
        "total_records": len(threat_data_store),
        "available_feeds": list(AVAILABLE_FEEDS.keys()),
        "api_endpoints": [
            "/feeds",
            "/feeds/{feed_name}",
            "/recent",
            "/search",
            "/stats"
        ]
    }

@app.get("/feeds")
async def list_feeds():
    """List all available data feeds."""
    return {
        "feeds": {name: asdict(feed) for name, feed in AVAILABLE_FEEDS.items()},
        "total_feeds": len(AVAILABLE_FEEDS)
    }

@app.get("/feeds/{feed_name}")
async def get_feed_data(
    feed_name: str,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0)
):
    """Get data from a specific feed."""
    if feed_name not in AVAILABLE_FEEDS:
        raise HTTPException(status_code=404, detail="Feed not found")
    
    # Filter data by type
    type_mapping = {
        "credentials": "credential_leak",
        "malware": "malware_url", 
        "phishing": "phishing_site",
        "cve": "cve_mention",
        "breaches": "data_breach",
        "darkweb": "dark_web_mention",
        "social": "social_media_leak"
    }
    
    target_type = type_mapping.get(feed_name)
    filtered_data = [item for item in threat_data_store if item.get("type") == target_type]
    
    # Apply pagination
    paginated_data = filtered_data[offset:offset + limit]
    
    return {
        "feed": feed_name,
        "total_records": len(filtered_data),
        "returned_records": len(paginated_data),
        "offset": offset,
        "limit": limit,
        "data": paginated_data
    }

@app.get("/recent")
async def get_recent_data(
    hours: int = Query(24, ge=1, le=168),  # Max 1 week
    limit: int = Query(100, ge=1, le=1000)
):
    """Get recent threat intelligence data."""
    cutoff_time = datetime.now() - timedelta(hours=hours)
    
    recent_data = []
    for item in threat_data_store:
        discovered_date = datetime.fromisoformat(item.get("discovered_date", ""))
        if discovered_date >= cutoff_time:
            recent_data.append(item)
    
    # Sort by discovered_date (newest first)
    recent_data.sort(key=lambda x: x.get("discovered_date", ""), reverse=True)
    
    return {
        "time_range_hours": hours,
        "total_recent_records": len(recent_data),
        "returned_records": min(len(recent_data), limit),
        "data": recent_data[:limit]
    }

@app.get("/search")
async def search_data(
    query: str = Query(..., min_length=3),
    data_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000)
):
    """Search threat intelligence data."""
    results = []
    query_lower = query.lower()
    
    for item in threat_data_store:
        # Search in relevant fields
        searchable_text = " ".join([
            str(item.get("domain", "")),
            str(item.get("url", "")),
            str(item.get("email", "")),
            str(item.get("company", "")),
            str(item.get("cve_id", "")),
            str(item.get("malware_family", "")),
            str(item.get("target_brand", ""))
        ]).lower()
        
        if query_lower in searchable_text:
            # Apply filters
            if data_type and item.get("type") != data_type:
                continue
            if severity and item.get("severity") != severity:
                continue
            
            results.append(item)
    
    return {
        "query": query,
        "filters": {"data_type": data_type, "severity": severity},
        "total_results": len(results),
        "returned_results": min(len(results), limit),
        "data": results[:limit]
    }

@app.get("/stats")
async def get_statistics():
    """Get statistics about the threat intelligence data."""
    stats = {
        "total_records": len(threat_data_store),
        "by_type": {},
        "by_severity": {},
        "by_source": {},
        "recent_24h": 0
    }
    
    cutoff_24h = datetime.now() - timedelta(hours=24)
    
    for item in threat_data_store:
        # Count by type
        item_type = item.get("type", "unknown")
        stats["by_type"][item_type] = stats["by_type"].get(item_type, 0) + 1
        
        # Count by severity
        severity = item.get("severity", "unknown")
        stats["by_severity"][severity] = stats["by_severity"].get(severity, 0) + 1
        
        # Count by source
        source = item.get("source", "unknown")
        stats["by_source"][source] = stats["by_source"].get(source, 0) + 1
        
        # Count recent records
        try:
            discovered_date = datetime.fromisoformat(item.get("discovered_date", ""))
            if discovered_date >= cutoff_24h:
                stats["recent_24h"] += 1
        except:
            pass
    
    return stats

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "mock-ail-service",
        "version": "1.0.0",
        "uptime": "running",
        "data_records": len(threat_data_store)
    }

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info"
    )