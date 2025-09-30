-- D-Vision Database Schema
-- Threat Intelligence Platform Database

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create custom types
CREATE TYPE threat_severity AS ENUM ('low', 'medium', 'high', 'critical');
CREATE TYPE threat_type AS ENUM (
    'credential_leak', 'malware_url', 'phishing_site', 'cve_mention',
    'data_breach', 'dark_web_mention', 'social_media_leak'
);
CREATE TYPE alert_status AS ENUM ('new', 'investigating', 'confirmed', 'false_positive', 'resolved');

-- Threat Intelligence Data Table
CREATE TABLE threat_intelligence (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id VARCHAR(255) UNIQUE NOT NULL, -- ID from AIL
    threat_type threat_type NOT NULL,
    severity threat_severity NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    source VARCHAR(100) NOT NULL, -- AIL feed source
    discovered_at TIMESTAMP WITH TIME ZONE NOT NULL,
    ingested_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_updated TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    
    -- Structured data fields
    domains TEXT[], -- Array of related domains
    urls TEXT[], -- Array of related URLs
    email_addresses TEXT[], -- Array of related emails
    ip_addresses INET[], -- Array of IP addresses
    file_hashes TEXT[], -- Array of file hashes
    cve_ids TEXT[], -- Array of CVE IDs
    
    -- Metadata
    confidence_score FLOAT CHECK (confidence_score >= 0 AND confidence_score <= 100),
    risk_score FLOAT CHECK (risk_score >= 0 AND risk_score <= 100),
    tags TEXT[], -- Array of tags
    raw_data JSONB, -- Original data from AIL
    processed_data JSONB, -- Enriched/processed data
    
    -- Indexing
    search_vector tsvector,
    
    CONSTRAINT unique_external_id UNIQUE (external_id)
);

-- Monitoring Rules Table
CREATE TABLE monitoring_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    rule_type VARCHAR(50) NOT NULL, -- 'domain', 'keyword', 'email', 'ip', etc.
    pattern TEXT NOT NULL, -- The pattern to match
    is_regex BOOLEAN DEFAULT FALSE,
    is_active BOOLEAN DEFAULT TRUE,
    severity threat_severity DEFAULT 'medium',
    
    -- Matching configuration
    match_domains BOOLEAN DEFAULT FALSE,
    match_urls BOOLEAN DEFAULT FALSE,
    match_emails BOOLEAN DEFAULT FALSE,
    match_content BOOLEAN DEFAULT TRUE,
    
    -- Notification settings
    send_email BOOLEAN DEFAULT TRUE,
    send_webhook BOOLEAN DEFAULT FALSE,
    webhook_url VARCHAR(500),
    
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_by UUID, -- Will reference users table when implemented
    
    CONSTRAINT unique_rule_name UNIQUE (name)
);

-- Alerts Table
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    threat_id UUID NOT NULL REFERENCES threat_intelligence(id) ON DELETE CASCADE,
    rule_id UUID NOT NULL REFERENCES monitoring_rules(id) ON DELETE CASCADE,
    
    status alert_status DEFAULT 'new',
    severity threat_severity NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    
    -- Match details
    matched_content TEXT, -- What content triggered the alert
    match_confidence FLOAT CHECK (match_confidence >= 0 AND match_confidence <= 100),
    
    -- Timestamps
    triggered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    acknowledged_at TIMESTAMP WITH TIME ZONE,
    resolved_at TIMESTAMP WITH TIME ZONE,
    
    -- Assignment
    assigned_to UUID, -- Will reference users table when implemented
    
    -- Additional metadata
    false_positive BOOLEAN DEFAULT FALSE,
    notes TEXT,
    metadata JSONB,
    
    CONSTRAINT valid_timestamps CHECK (
        acknowledged_at IS NULL OR acknowledged_at >= triggered_at
    ),
    CONSTRAINT valid_resolution CHECK (
        resolved_at IS NULL OR resolved_at >= triggered_at
    )
);

-- Sources Table (tracks data sources from AIL)
CREATE TABLE data_sources (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    source_type VARCHAR(50) NOT NULL, -- 'feed', 'crawler', 'api', etc.
    is_active BOOLEAN DEFAULT TRUE,
    
    -- Connection details
    endpoint_url VARCHAR(500),
    last_sync TIMESTAMP WITH TIME ZONE,
    sync_frequency_minutes INTEGER DEFAULT 60,
    
    -- Statistics
    total_records BIGINT DEFAULT 0,
    records_today BIGINT DEFAULT 0,
    last_error TEXT,
    error_count INTEGER DEFAULT 0,
    
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Processing Queue Table
CREATE TABLE processing_queue (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id VARCHAR(255) NOT NULL,
    source_name VARCHAR(100) NOT NULL,
    raw_data JSONB NOT NULL,
    
    status VARCHAR(50) DEFAULT 'pending', -- 'pending', 'processing', 'completed', 'failed'
    attempts INTEGER DEFAULT 0,
    max_attempts INTEGER DEFAULT 3,
    
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    
    CONSTRAINT valid_attempts CHECK (attempts >= 0 AND attempts <= max_attempts)
);

-- Create indexes for performance
CREATE INDEX idx_threat_intelligence_type ON threat_intelligence(threat_type);
CREATE INDEX idx_threat_intelligence_severity ON threat_intelligence(severity);
CREATE INDEX idx_threat_intelligence_discovered ON threat_intelligence(discovered_at DESC);
CREATE INDEX idx_threat_intelligence_domains ON threat_intelligence USING GIN(domains);
CREATE INDEX idx_threat_intelligence_search ON threat_intelligence USING GIN(search_vector);
CREATE INDEX idx_threat_intelligence_tags ON threat_intelligence USING GIN(tags);

CREATE INDEX idx_alerts_status ON alerts(status);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_triggered ON alerts(triggered_at DESC);
CREATE INDEX idx_alerts_threat_id ON alerts(threat_id);
CREATE INDEX idx_alerts_rule_id ON alerts(rule_id);

CREATE INDEX idx_monitoring_rules_active ON monitoring_rules(is_active);
CREATE INDEX idx_monitoring_rules_type ON monitoring_rules(rule_type);

CREATE INDEX idx_processing_queue_status ON processing_queue(status);
CREATE INDEX idx_processing_queue_created ON processing_queue(created_at);

-- Function to update search vector
CREATE OR REPLACE FUNCTION update_threat_search_vector()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_vector := 
        setweight(to_tsvector('english', COALESCE(NEW.title, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.description, '')), 'B') ||
        setweight(to_tsvector('english', COALESCE(array_to_string(NEW.domains, ' '), '')), 'C') ||
        setweight(to_tsvector('english', COALESCE(array_to_string(NEW.tags, ' '), '')), 'D');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Trigger to automatically update search vector
CREATE TRIGGER threat_search_vector_update
    BEFORE INSERT OR UPDATE ON threat_intelligence
    FOR EACH ROW EXECUTE FUNCTION update_threat_search_vector();

-- Function to update timestamps
CREATE OR REPLACE FUNCTION update_modified_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Triggers for updating timestamps
CREATE TRIGGER update_monitoring_rules_modtime
    BEFORE UPDATE ON monitoring_rules
    FOR EACH ROW EXECUTE FUNCTION update_modified_column();

-- Insert default monitoring rules
INSERT INTO monitoring_rules (name, description, rule_type, pattern, severity, match_domains, match_urls, match_content) VALUES
('High-Value Domains', 'Monitor for mentions of important company domains', 'domain', 'example.com|important-site.net', 'high', true, true, true),
('Executive Email Monitoring', 'Monitor for executive email addresses in leaks', 'email', '@(company|organization)\.com$', 'critical', false, false, true),
('Critical CVEs', 'Monitor for critical vulnerability mentions', 'keyword', 'CVE-202[0-9]-[0-9]+', 'high', false, false, true),
('Malware Family Detection', 'Monitor for specific malware families', 'keyword', 'emotet|trickbot|qakbot|cobalt strike', 'high', false, false, true),
('Data Breach Keywords', 'Monitor for data breach indicators', 'keyword', 'database dump|leaked credentials|stolen data', 'medium', false, false, true);

-- Insert default data sources
INSERT INTO data_sources (name, description, source_type, endpoint_url, sync_frequency_minutes) VALUES
('Mock AIL - Credentials', 'Leaked credentials from mock AIL service', 'api', 'http://mock-ail:8000/feeds/credentials', 30),
('Mock AIL - Malware', 'Malware URLs from mock AIL service', 'api', 'http://mock-ail:8000/feeds/malware', 60),
('Mock AIL - Phishing', 'Phishing sites from mock AIL service', 'api', 'http://mock-ail:8000/feeds/phishing', 30),
('Mock AIL - CVE', 'CVE mentions from mock AIL service', 'api', 'http://mock-ail:8000/feeds/cve', 120),
('Mock AIL - Breaches', 'Data breaches from mock AIL service', 'api', 'http://mock-ail:8000/feeds/breaches', 240),
('Mock AIL - Dark Web', 'Dark web mentions from mock AIL service', 'api', 'http://mock-ail:8000/feeds/darkweb', 60),
('Mock AIL - Social Media', 'Social media leaks from mock AIL service', 'api', 'http://mock-ail:8000/feeds/social', 30);

-- Grant permissions (adjust as needed)
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO dvision;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO dvision;