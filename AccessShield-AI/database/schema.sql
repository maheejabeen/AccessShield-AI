-- =====================================================================
-- AccessShield AI - MySQL 8 database schema (reference)
-- The Spring Boot app creates/updates these tables automatically
-- (spring.jpa.hibernate.ddl-auto=update). You only need:
--     CREATE DATABASE accessshield_db;
-- This file documents the design and can be used for manual setup.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS accessshield_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE accessshield_db;

-- Customer organization (multi-organization ready)
CREATE TABLE IF NOT EXISTS organizations (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(120) NOT NULL UNIQUE,
    plan        VARCHAR(30)  NOT NULL,              -- FREE_TRIAL / PROFESSIONAL / ENTERPRISE
    created_at  DATETIME(6)  NOT NULL
);

-- User accounts (password stored ONLY as BCrypt hash; MFA secret AES-GCM encrypted)
CREATE TABLE IF NOT EXISTS users (
    id                            BIGINT AUTO_INCREMENT PRIMARY KEY,
    full_name                     VARCHAR(100) NOT NULL,
    email                         VARCHAR(150) NOT NULL UNIQUE,
    password_hash                 VARCHAR(100) NOT NULL,
    role                          VARCHAR(20)  NOT NULL,   -- ADMIN / EMPLOYEE
    status                        VARCHAR(20)  NOT NULL,   -- ACTIVE / LOCKED / SUSPENDED
    organization_id               BIGINT NULL,
    department                    VARCHAR(100),
    failed_attempts               INT NOT NULL DEFAULT 0,
    locked_until                  DATETIME(6) NULL,
    mfa_enabled                   BIT NOT NULL DEFAULT 0,
    mfa_secret_encrypted          VARCHAR(255),
    mfa_pending_secret_encrypted  VARCHAR(255),
    must_change_password          BIT NOT NULL DEFAULT 0,
    risk_score                    INT NOT NULL DEFAULT 0,  -- 0..100
    system_account                BIT NOT NULL DEFAULT 0,  -- simulation-lab accounts
    last_login_at                 DATETIME(6),
    last_login_ip                 VARCHAR(64),
    password_changed_at           DATETIME(6),
    created_at                    DATETIME(6) NOT NULL,
    CONSTRAINT fk_users_org FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

-- Login sessions; JWT "jti" = session id, so tokens can be revoked server-side
CREATE TABLE IF NOT EXISTS user_sessions (
    id              VARCHAR(36) PRIMARY KEY,
    user_id         BIGINT NOT NULL,
    ip_address      VARCHAR(64),
    user_agent      VARCHAR(300),
    created_at      DATETIME(6) NOT NULL,
    expires_at      DATETIME(6) NOT NULL,
    last_seen_at    DATETIME(6),
    revoked         BIT NOT NULL DEFAULT 0,
    revoked_reason  VARCHAR(200),
    revoked_at      DATETIME(6),
    simulated       BIT NOT NULL DEFAULT 0,
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id),
    INDEX idx_sessions_user (user_id)
);

-- Devices (browser fingerprints) a user has signed in from
CREATE TABLE IF NOT EXISTS known_devices (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id        BIGINT NOT NULL,
    fingerprint    VARCHAR(64) NOT NULL,
    label          VARCHAR(120),
    last_ip        VARCHAR(64),
    first_seen_at  DATETIME(6),
    last_seen_at   DATETIME(6),
    CONSTRAINT fk_devices_user FOREIGN KEY (user_id) REFERENCES users(id),
    CONSTRAINT uk_device UNIQUE (user_id, fingerprint)
);

-- Tamper-evident audit log (hash chain: hash = SHA-256(previous_hash + fields))
CREATE TABLE IF NOT EXISTS security_events (
    id             BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_type     VARCHAR(40)  NOT NULL,
    severity       VARCHAR(10)  NOT NULL,   -- LOW / MEDIUM / HIGH / CRITICAL
    outcome        VARCHAR(10)  NOT NULL,   -- SUCCESS / BLOCKED / DETECTED / ALLOWED / INFO
    user_email     VARCHAR(150),
    ip_address     VARCHAR(64),
    user_agent     VARCHAR(300),
    resource       VARCHAR(200),
    details        VARCHAR(1000),
    simulated      BIT NOT NULL DEFAULT 0,
    created_at     DATETIME(6) NOT NULL,
    previous_hash  VARCHAR(64),
    hash           VARCHAR(64) NOT NULL,
    INDEX idx_events_created (created_at),
    INDEX idx_events_type (event_type),
    INDEX idx_events_email (user_email),
    INDEX idx_events_ip (ip_address)
);

-- Alerts raised by the detection engine
CREATE TABLE IF NOT EXISTS alerts (
    id                  BIGINT AUTO_INCREMENT PRIMARY KEY,
    rule_key            VARCHAR(40)  NOT NULL,
    title               VARCHAR(200) NOT NULL,
    description         VARCHAR(1000),
    severity            VARCHAR(10)  NOT NULL,
    status              VARCHAR(15)  NOT NULL,   -- OPEN / ACKNOWLEDGED / RESOLVED
    affected_user       VARCHAR(150),
    source_ip           VARCHAR(64),
    affected_resource   VARCHAR(200),
    recommended_action  VARCHAR(500),
    occurrences         INT NOT NULL DEFAULT 1,
    simulated           BIT NOT NULL DEFAULT 0,
    trigger_event_id    BIGINT,
    created_at          DATETIME(6) NOT NULL,
    last_seen_at        DATETIME(6),
    resolved_at         DATETIME(6),
    resolved_by         VARCHAR(150),
    resolution_note     VARCHAR(500),
    INDEX idx_alerts_status (status),
    INDEX idx_alerts_created (created_at)
);

-- Configurable detection rules
CREATE TABLE IF NOT EXISTS detection_rules (
    rule_key         VARCHAR(40) PRIMARY KEY,
    name             VARCHAR(100) NOT NULL,
    description      VARCHAR(500),
    enabled          BIT NOT NULL DEFAULT 1,
    threshold        INT NOT NULL,
    window_minutes   INT NOT NULL,
    severity         VARCHAR(10) NOT NULL,
    threshold_label  VARCHAR(100)
);

-- Attack simulation lab history
CREATE TABLE IF NOT EXISTS simulation_runs (
    id                BIGINT AUTO_INCREMENT PRIMARY KEY,
    scenario          VARCHAR(40) NOT NULL,
    started_by        VARCHAR(150),
    started_at        DATETIME(6),
    finished_at       DATETIME(6),
    passed            BIT NOT NULL,
    requests_sent     INT NOT NULL,
    requests_blocked  INT NOT NULL,
    events_generated  INT NOT NULL,
    alerts_generated  INT NOT NULL,
    summary           VARCHAR(1000)
);

-- Contact & support messages
CREATE TABLE IF NOT EXISTS contact_messages (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(100)  NOT NULL,
    email       VARCHAR(150)  NOT NULL,
    company     VARCHAR(120),
    topic       VARCHAR(40),
    message     VARCHAR(2000) NOT NULL,
    created_at  DATETIME(6)
);

-- Recommended: a least-privilege database user for the application
-- CREATE USER 'accessshield_app'@'localhost' IDENTIFIED BY '<strong password>';
-- GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES ON accessshield_db.* TO 'accessshield_app'@'localhost';
-- (After the first start you can remove CREATE/ALTER and set ddl-auto=validate.)
