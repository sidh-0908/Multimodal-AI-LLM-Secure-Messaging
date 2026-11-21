CREATE INDEX idx_ai_analysis_recipient_message
        ON ai_analysis(recipient_id, message_id, analysis_id DESC)
    ;

CREATE INDEX idx_analysis_jobs_recipient_message
        ON analysis_jobs(recipient_id, message_id)
    ;

CREATE INDEX idx_analysis_jobs_recipient_recent
        ON analysis_jobs(
            recipient_id,
            COALESCE(finished_at, updated_at) DESC,
            job_id DESC
        )
    ;

CREATE INDEX idx_analysis_jobs_status_updated
        ON analysis_jobs(status, updated_at)
    ;

CREATE INDEX idx_chats_user1_id
        ON chats(user1_id)
    ;

CREATE INDEX idx_chats_user2_id
        ON chats(user2_id)
    ;

CREATE INDEX idx_messages_chat_id_cursor
        ON messages(chat_id, message_id DESC)
    ;

CREATE UNIQUE INDEX idx_messages_chat_message_number
        ON messages(chat_id, message_number)
        WHERE message_number > 0
    ;

CREATE INDEX idx_messages_chat_sent
        ON messages(chat_id, sent_at DESC, message_id DESC)
    ;

CREATE UNIQUE INDEX idx_messages_sender_client_message_id
        ON messages(sender_id, client_message_id)
        WHERE client_message_id IS NOT NULL
        ;

CREATE INDEX idx_reports_expiry ON reports(expires_at);

CREATE INDEX idx_reports_recipient_analysis_report
        ON reports(recipient_id, analysis_id, report_id DESC)
    ;

CREATE INDEX idx_reports_recipient_created_at
        ON reports(recipient_id, created_at DESC, report_id DESC);

CREATE INDEX idx_reports_recipient_recent_snapshot
        ON reports(recipient_id, analysis_date DESC, analysis_time DESC, report_id DESC)
    ;

CREATE UNIQUE INDEX idx_reports_recipient_report_number
        ON reports(recipient_id, report_number)
        WHERE recipient_id IS NOT NULL AND report_number > 0
    ;

CREATE INDEX idx_reports_recipient_status_expiry
        ON reports(recipient_id, sender_status, expires_at)
    ;

-- implicit index sqlite_autoindex_analysis_jobs_1;

-- implicit index sqlite_autoindex_analysis_jobs_2;

-- implicit index sqlite_autoindex_confidence_history_1;

-- implicit index sqlite_autoindex_contacts_1;

-- implicit index sqlite_autoindex_report_list_index_metadata_1;

-- implicit index sqlite_autoindex_user_chat_state_1;

-- implicit index sqlite_autoindex_users_1;

CREATE TABLE ai_analysis (
            analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            analysis_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            threat_category TEXT,
            risk_level TEXT,
            confidence REAL,
            explanation TEXT, analysis_result TEXT, recipient_id INTEGER REFERENCES users(user_id), confidence_score REAL, confidence_method TEXT, confidence_explanation TEXT, confidence_calibration_status TEXT, confidence_components TEXT,
            FOREIGN KEY (message_id) REFERENCES messages(message_id)
        );

CREATE TABLE "analysis_jobs" (
                job_id TEXT PRIMARY KEY,
                message_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('queued', 'running', 'completed', 'partial', 'unsupported', 'timeout', 'failed', 'cancelled', 'deleted')
                ),
                progress_json TEXT NOT NULL DEFAULT '[]',
                progress_percent INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                force_refresh INTEGER NOT NULL DEFAULT 0,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                worker_token TEXT,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                started_at TIMESTAMP,
                finished_at TIMESTAMP,
                UNIQUE (message_id, recipient_id),
                FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE,
                FOREIGN KEY (recipient_id) REFERENCES users(user_id)
            );

CREATE TABLE chats (
            chat_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user1_id INTEGER NOT NULL,
            user2_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user1_id) REFERENCES users(user_id),
            FOREIGN KEY (user2_id) REFERENCES users(user_id)
        );

CREATE TABLE confidence_history (
        entity_table TEXT NOT NULL CHECK(entity_table IN ('ai_analysis', 'reports')),
        entity_id INTEGER NOT NULL,
        original_analysis_result TEXT,
        original_confidence REAL,
        original_row_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(entity_table, entity_id)
    );

CREATE TABLE contacts (
            contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            contact_user_id INTEGER NOT NULL,
            saved_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, contact_user_id),
            FOREIGN KEY (user_id) REFERENCES users(user_id),
            FOREIGN KEY (contact_user_id) REFERENCES users(user_id)
        );

CREATE TABLE messages (
            message_id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            message_text TEXT,
            attachment_type TEXT,
            attachment_path TEXT,
            url TEXT,
            sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, attachment_name TEXT, client_message_id TEXT, message_number INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (chat_id) REFERENCES chats(chat_id),
            FOREIGN KEY (sender_id) REFERENCES users(user_id)
        );

CREATE TABLE report_list_index (
        report_id INTEGER PRIMARY KEY REFERENCES reports(report_id) ON DELETE CASCADE,
        outcome TEXT NOT NULL, risk TEXT NOT NULL, status TEXT NOT NULL,
        incomplete INTEGER NOT NULL, summary_json TEXT NOT NULL, search_text TEXT NOT NULL
    );

CREATE TABLE report_list_index_metadata (
        key TEXT PRIMARY KEY, value TEXT NOT NULL
    );

CREATE TABLE "reports" (
                    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_number INTEGER NOT NULL DEFAULT 0,
                    analysis_id INTEGER NOT NULL,
                    sender_id INTEGER NOT NULL,
                    sender_status TEXT,
                    analysis_date TEXT,
                    analysis_time TEXT,
                    content_analyzed TEXT,
                    threat_category TEXT,
                    risk_level TEXT,
                    evidence TEXT,
                    explanation TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL,
                    recipient_id INTEGER REFERENCES users(user_id),
                    analysis_result TEXT, confidence_score REAL, confidence_method TEXT, confidence_explanation TEXT, confidence_calibration_status TEXT, confidence_components TEXT,
                    FOREIGN KEY (sender_id) REFERENCES users(user_id)
                );

CREATE TABLE sqlite_sequence(name,seq);

CREATE TABLE uploaded_files (
            file_id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(user_id)
        );

CREATE TABLE user_chat_state (
            user_id INTEGER NOT NULL,
            chat_id INTEGER NOT NULL,
            cleared_through_message_id INTEGER NOT NULL DEFAULT 0,
            deleted_through_message_id INTEGER,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_read_message_id INTEGER NOT NULL DEFAULT 0, message_number_offset INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, chat_id),
            FOREIGN KEY (user_id) REFERENCES users(user_id),
            FOREIGN KEY (chat_id) REFERENCES chats(chat_id)
        );

CREATE TABLE user_security_settings (
            user_id INTEGER PRIMARY KEY REFERENCES users(user_id),
            ai_protection_enabled INTEGER NOT NULL DEFAULT 1 CHECK (ai_protection_enabled IN (0, 1)),
            unknown_sender_scanning_enabled INTEGER NOT NULL DEFAULT 1 CHECK (unknown_sender_scanning_enabled IN (0, 1)),
            security_notifications_enabled INTEGER NOT NULL DEFAULT 1 CHECK (security_notifications_enabled IN (0, 1)),
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        , dark_mode_enabled INTEGER NOT NULL DEFAULT 1 CHECK (dark_mode_enabled IN (0, 1)));

CREATE TABLE users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        , is_active INTEGER NOT NULL DEFAULT 1);

CREATE TRIGGER delete_ai_analysis_confidence_history
            AFTER DELETE ON ai_analysis BEGIN DELETE FROM confidence_history
            WHERE entity_table = 'ai_analysis' AND entity_id = OLD.analysis_id; END;

CREATE TRIGGER delete_reports_confidence_history
            AFTER DELETE ON reports BEGIN DELETE FROM confidence_history
            WHERE entity_table = 'reports' AND entity_id = OLD.report_id; END;

CREATE TRIGGER enforce_ai_analysis_confidence_insert
                BEFORE INSERT ON ai_analysis BEGIN
            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')
                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100
                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;
            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0
                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0
                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0
                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;
            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1
                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;
            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'
                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;
            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1
                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;
            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')
                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'
                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status
                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)
                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)
                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;
        SELECT CASE WHEN NEW.confidence IS NOT NEW.confidence_score
                THEN RAISE(ABORT, 'analysis confidence aliases must match') END; END;

CREATE TRIGGER enforce_ai_analysis_confidence_update
                BEFORE UPDATE ON ai_analysis BEGIN
            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')
                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100
                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;
            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0
                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0
                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0
                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;
            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1
                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;
            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'
                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;
            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1
                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;
            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')
                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'
                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status
                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)
                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)
                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;
        SELECT CASE WHEN NEW.confidence IS NOT NEW.confidence_score
                THEN RAISE(ABORT, 'analysis confidence aliases must match') END; END;

CREATE TRIGGER enforce_reports_confidence_insert
                BEFORE INSERT ON reports BEGIN
            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')
                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100
                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;
            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0
                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0
                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0
                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;
            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1
                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;
            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'
                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;
            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1
                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;
            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')
                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'
                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status
                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)
                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)
                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;
         END;

CREATE TRIGGER enforce_reports_confidence_update
                BEFORE UPDATE ON reports BEGIN
            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')
                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100
                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;
            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0
                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0
                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0
                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;
            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1
                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;
            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'
                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;
            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1
                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;
            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')
                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'
                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score
                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation
                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status
                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)
                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)
                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;
         END;

CREATE TRIGGER invalidate_report_list_index
        AFTER UPDATE OF analysis_result, content_analyzed, threat_category, risk_level, explanation, sender_status ON reports
        BEGIN DELETE FROM report_list_index WHERE report_id = NEW.report_id; END;
