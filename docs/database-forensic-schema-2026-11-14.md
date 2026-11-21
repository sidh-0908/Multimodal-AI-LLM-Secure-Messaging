# Complete schema and column audit ? 14 November 2026

Read-only backup inventory. Duplicate column values are expected for non-unique fields; only declared key/semantic violations indicate defects. Exact CREATE statements retain CHECK constraints and trigger logic.

## ai_analysis

Rows: 181. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| analysis_id | INTEGER | 1 | False | None | 0 | 0 |
| message_id | INTEGER | 0 | True | None | 0 | 0 |
| analysis_time | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |
| threat_category | TEXT | 0 | False | None | 0 | 173 |
| risk_level | TEXT | 0 | False | None | 0 | 176 |
| confidence | REAL | 0 | False | None | 0 | 158 |
| explanation | TEXT | 0 | False | None | 0 | 73 |
| analysis_result | TEXT | 0 | False | None | 0 | 0 |
| recipient_id | INTEGER | 0 | False | None | 0 | 179 |
| confidence_score | REAL | 0 | False | None | 0 | 158 |
| confidence_method | TEXT | 0 | False | None | 0 | 180 |
| confidence_explanation | TEXT | 0 | False | None | 0 | 134 |
| confidence_calibration_status | TEXT | 0 | False | None | 0 | 180 |
| confidence_components | TEXT | 0 | False | None | 0 | 111 |

```sql
CREATE TABLE ai_analysis (
            analysis_id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            analysis_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            threat_category TEXT,
            risk_level TEXT,
            confidence REAL,
            explanation TEXT, analysis_result TEXT, recipient_id INTEGER REFERENCES users(user_id), confidence_score REAL, confidence_method TEXT, confidence_explanation TEXT, confidence_calibration_status TEXT, confidence_components TEXT,
            FOREIGN KEY (message_id) REFERENCES messages(message_id)
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "messages",
    "from": "message_id",
    "to": "message_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "users",
    "from": "recipient_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "idx_ai_analysis_recipient_message",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 8,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 1,
          "name": "message_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 0,
          "name": "analysis_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_ai_analysis_recipient_message\n        ON ai_analysis(recipient_id, message_id, analysis_id DESC)\n    "
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "analysis_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[
  {
    "type": "trigger",
    "name": "delete_ai_analysis_confidence_history",
    "tbl_name": "ai_analysis",
    "sql": "CREATE TRIGGER delete_ai_analysis_confidence_history\n            AFTER DELETE ON ai_analysis BEGIN DELETE FROM confidence_history\n            WHERE entity_table = 'ai_analysis' AND entity_id = OLD.analysis_id; END"
  },
  {
    "type": "trigger",
    "name": "enforce_ai_analysis_confidence_insert",
    "tbl_name": "ai_analysis",
    "sql": "CREATE TRIGGER enforce_ai_analysis_confidence_insert\n                BEFORE INSERT ON ai_analysis BEGIN \n            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')\n                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100\n                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;\n            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0\n                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0\n                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0\n                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;\n            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1\n                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;\n            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'\n                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;\n            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1\n                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;\n            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')\n                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'\n                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)\n                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)\n                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;\n        SELECT CASE WHEN NEW.confidence IS NOT NEW.confidence_score\n                THEN RAISE(ABORT, 'analysis confidence aliases must match') END; END"
  },
  {
    "type": "trigger",
    "name": "enforce_ai_analysis_confidence_update",
    "tbl_name": "ai_analysis",
    "sql": "CREATE TRIGGER enforce_ai_analysis_confidence_update\n                BEFORE UPDATE ON ai_analysis BEGIN \n            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')\n                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100\n                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;\n            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0\n                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0\n                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0\n                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;\n            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1\n                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;\n            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'\n                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;\n            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1\n                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;\n            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')\n                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'\n                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)\n                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)\n                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;\n        SELECT CASE WHEN NEW.confidence IS NOT NEW.confidence_score\n                THEN RAISE(ABORT, 'analysis confidence aliases must match') END; END"
  }
]
```

## analysis_jobs

Rows: 159. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| job_id | TEXT | 1 | False | None | 0 | 0 |
| message_id | INTEGER | 0 | True | None | 0 | 0 |
| recipient_id | INTEGER | 0 | True | None | 0 | 157 |
| status | TEXT | 0 | True | None | 0 | 156 |
| progress_json | TEXT | 0 | True | '[]' | 0 | 129 |
| progress_percent | INTEGER | 0 | True | 0 | 0 | 154 |
| error | TEXT | 0 | False | None | 76 | 50 |
| force_refresh | INTEGER | 0 | True | 0 | 0 | 157 |
| attempt_count | INTEGER | 0 | True | 0 | 0 | 156 |
| worker_token | TEXT | 0 | False | None | 159 | 0 |
| created_at | TIMESTAMP | 0 | True | CURRENT_TIMESTAMP | 0 | 0 |
| updated_at | TIMESTAMP | 0 | True | CURRENT_TIMESTAMP | 0 | 23 |
| started_at | TIMESTAMP | 0 | False | None | 0 | 0 |
| finished_at | TIMESTAMP | 0 | False | None | 0 | 0 |

```sql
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
            )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "recipient_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "messages",
    "from": "message_id",
    "to": "message_id",
    "on_update": "NO ACTION",
    "on_delete": "CASCADE",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "idx_analysis_jobs_recipient_recent",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 2,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -2,
          "name": null,
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 0,
          "name": "job_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_analysis_jobs_recipient_recent\n        ON analysis_jobs(\n            recipient_id,\n            COALESCE(finished_at, updated_at) DESC,\n            job_id DESC\n        )\n    "
    },
    {
      "seq": 1,
      "name": "idx_analysis_jobs_status_updated",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 3,
          "name": "status",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 11,
          "name": "updated_at",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_analysis_jobs_status_updated\n        ON analysis_jobs(status, updated_at)\n    "
    },
    {
      "seq": 2,
      "name": "idx_analysis_jobs_recipient_message",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 2,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 1,
          "name": "message_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_analysis_jobs_recipient_message\n        ON analysis_jobs(recipient_id, message_id)\n    "
    },
    {
      "seq": 3,
      "name": "sqlite_autoindex_analysis_jobs_2",
      "unique": 1,
      "origin": "u",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "message_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 2,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    },
    {
      "seq": 4,
      "name": "sqlite_autoindex_analysis_jobs_1",
      "unique": 1,
      "origin": "pk",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 0,
          "name": "job_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "job_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_analysis_jobs_2",
      "columns": [
        "message_id",
        "recipient_id"
      ],
      "duplicate_groups": 0,
      "partial": 0
    },
    {
      "source": "sqlite_autoindex_analysis_jobs_1",
      "columns": [
        "job_id"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## chats

Rows: 3. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| chat_id | INTEGER | 1 | False | None | 0 | 0 |
| user1_id | INTEGER | 0 | True | None | 0 | 0 |
| user2_id | INTEGER | 0 | True | None | 0 | 1 |
| created_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |

```sql
CREATE TABLE chats (
            chat_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user1_id INTEGER NOT NULL,
            user2_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user1_id) REFERENCES users(user_id),
            FOREIGN KEY (user2_id) REFERENCES users(user_id)
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "user2_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "users",
    "from": "user1_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "idx_chats_user2_id",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 2,
          "name": "user2_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_chats_user2_id\n        ON chats(user2_id)\n    "
    },
    {
      "seq": 1,
      "name": "idx_chats_user1_id",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "user1_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_chats_user1_id\n        ON chats(user1_id)\n    "
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "chat_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## confidence_history

Rows: 317. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| entity_table | TEXT | 1 | True | None | 0 | 315 |
| entity_id | INTEGER | 2 | True | None | 0 | 157 |
| original_analysis_result | TEXT | 0 | False | None | 0 | 157 |
| original_confidence | REAL | 0 | False | None | 317 | 0 |
| original_row_json | TEXT | 0 | True | None | 0 | 0 |
| recorded_at | TEXT | 0 | True | CURRENT_TIMESTAMP | 0 | 315 |

```sql
CREATE TABLE confidence_history (
        entity_table TEXT NOT NULL CHECK(entity_table IN ('ai_analysis', 'reports')),
        entity_id INTEGER NOT NULL,
        original_analysis_result TEXT,
        original_confidence REAL,
        original_row_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(entity_table, entity_id)
    )
```

Foreign keys:

```json
[]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "sqlite_autoindex_confidence_history_1",
      "unique": 1,
      "origin": "pk",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 0,
          "name": "entity_table",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 1,
          "name": "entity_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "entity_table",
        "entity_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_confidence_history_1",
      "columns": [
        "entity_table",
        "entity_id"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## contacts

Rows: 2. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| contact_id | INTEGER | 1 | False | None | 0 | 0 |
| user_id | INTEGER | 0 | True | None | 0 | 0 |
| contact_user_id | INTEGER | 0 | True | None | 0 | 0 |
| saved_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |

```sql
CREATE TABLE contacts (
            contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            contact_user_id INTEGER NOT NULL,
            saved_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, contact_user_id),
            FOREIGN KEY (user_id) REFERENCES users(user_id),
            FOREIGN KEY (contact_user_id) REFERENCES users(user_id)
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "contact_user_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "users",
    "from": "user_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "sqlite_autoindex_contacts_1",
      "unique": 1,
      "origin": "u",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "user_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 2,
          "name": "contact_user_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "contact_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_contacts_1",
      "columns": [
        "user_id",
        "contact_user_id"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## messages

Rows: 308. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| message_id | INTEGER | 1 | False | None | 0 | 0 |
| chat_id | INTEGER | 0 | True | None | 0 | 305 |
| sender_id | INTEGER | 0 | True | None | 0 | 304 |
| message_text | TEXT | 0 | False | None | 0 | 289 |
| attachment_type | TEXT | 0 | False | None | 19 | 262 |
| attachment_path | TEXT | 0 | False | None | 19 | 0 |
| url | TEXT | 0 | False | None | 308 | 0 |
| sent_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |
| attachment_name | TEXT | 0 | False | None | 19 | 189 |
| client_message_id | TEXT | 0 | False | None | 55 | 0 |
| message_number | INTEGER | 0 | True | 0 | 0 | 17 |

```sql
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
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "sender_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "chats",
    "from": "chat_id",
    "to": "chat_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "idx_messages_chat_id_cursor",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "chat_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 0,
          "name": "message_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_messages_chat_id_cursor\n        ON messages(chat_id, message_id DESC)\n    "
    },
    {
      "seq": 1,
      "name": "idx_messages_chat_sent",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "chat_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 7,
          "name": "sent_at",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 0,
          "name": "message_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_messages_chat_sent\n        ON messages(chat_id, sent_at DESC, message_id DESC)\n    "
    },
    {
      "seq": 2,
      "name": "idx_messages_chat_message_number",
      "unique": 1,
      "origin": "c",
      "partial": 1,
      "columns": [
        {
          "seqno": 0,
          "cid": 1,
          "name": "chat_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 10,
          "name": "message_number",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE UNIQUE INDEX idx_messages_chat_message_number\n        ON messages(chat_id, message_number)\n        WHERE message_number > 0\n    "
    },
    {
      "seq": 3,
      "name": "idx_messages_sender_client_message_id",
      "unique": 1,
      "origin": "c",
      "partial": 1,
      "columns": [
        {
          "seqno": 0,
          "cid": 2,
          "name": "sender_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 9,
          "name": "client_message_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE UNIQUE INDEX idx_messages_sender_client_message_id\n        ON messages(sender_id, client_message_id)\n        WHERE client_message_id IS NOT NULL\n        "
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "message_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "idx_messages_chat_message_number",
      "columns": [
        "chat_id",
        "message_number"
      ],
      "duplicate_groups": 0,
      "partial": 1
    },
    {
      "source": "idx_messages_sender_client_message_id",
      "columns": [
        "sender_id",
        "client_message_id"
      ],
      "duplicate_groups": 0,
      "partial": 1
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## report_list_index

Rows: 178. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| report_id | INTEGER | 1 | False | None | 0 | 0 |
| outcome | TEXT | 0 | True | None | 0 | 175 |
| risk | TEXT | 0 | True | None | 0 | 173 |
| status | TEXT | 0 | True | None | 0 | 174 |
| incomplete | INTEGER | 0 | True | None | 0 | 176 |
| summary_json | TEXT | 0 | True | None | 0 | 27 |
| search_text | TEXT | 0 | True | None | 0 | 43 |

```sql
CREATE TABLE report_list_index (
        report_id INTEGER PRIMARY KEY REFERENCES reports(report_id) ON DELETE CASCADE,
        outcome TEXT NOT NULL, risk TEXT NOT NULL, status TEXT NOT NULL,
        incomplete INTEGER NOT NULL, summary_json TEXT NOT NULL, search_text TEXT NOT NULL
    )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "reports",
    "from": "report_id",
    "to": "report_id",
    "on_update": "NO ACTION",
    "on_delete": "CASCADE",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "report_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## report_list_index_metadata

Rows: 1. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| key | TEXT | 1 | False | None | 0 | 0 |
| value | TEXT | 0 | True | None | 0 | 0 |

```sql
CREATE TABLE report_list_index_metadata (
        key TEXT PRIMARY KEY, value TEXT NOT NULL
    )
```

Foreign keys:

```json
[]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "sqlite_autoindex_report_list_index_metadata_1",
      "unique": 1,
      "origin": "pk",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 0,
          "name": "key",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "key"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_report_list_index_metadata_1",
      "columns": [
        "key"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## reports

Rows: 178. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| report_id | INTEGER | 1 | False | None | 0 | 0 |
| report_number | INTEGER | 0 | True | 0 | 0 | 3 |
| analysis_id | INTEGER | 0 | True | None | 0 | 0 |
| sender_id | INTEGER | 0 | True | None | 0 | 176 |
| sender_status | TEXT | 0 | False | None | 0 | 177 |
| analysis_date | TEXT | 0 | False | None | 0 | 165 |
| analysis_time | TEXT | 0 | False | None | 0 | 0 |
| content_analyzed | TEXT | 0 | False | None | 0 | 84 |
| threat_category | TEXT | 0 | False | None | 0 | 170 |
| risk_level | TEXT | 0 | False | None | 0 | 173 |
| evidence | TEXT | 0 | False | None | 0 | 41 |
| explanation | TEXT | 0 | False | None | 0 | 72 |
| created_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |
| expires_at | TIMESTAMP | 0 | True | None | 0 | 0 |
| recipient_id | INTEGER | 0 | False | None | 0 | 176 |
| analysis_result | TEXT | 0 | False | None | 0 | 0 |
| confidence_score | REAL | 0 | False | None | 0 | 155 |
| confidence_method | TEXT | 0 | False | None | 0 | 177 |
| confidence_explanation | TEXT | 0 | False | None | 0 | 131 |
| confidence_calibration_status | TEXT | 0 | False | None | 0 | 177 |
| confidence_components | TEXT | 0 | False | None | 0 | 109 |

```sql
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
                )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "sender_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "users",
    "from": "recipient_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "idx_reports_recipient_created_at",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 14,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 12,
          "name": "created_at",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 0,
          "name": "report_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_reports_recipient_created_at\n        ON reports(recipient_id, created_at DESC, report_id DESC)"
    },
    {
      "seq": 1,
      "name": "idx_reports_expiry",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 13,
          "name": "expires_at",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_reports_expiry ON reports(expires_at)"
    },
    {
      "seq": 2,
      "name": "idx_reports_recipient_recent_snapshot",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 14,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 5,
          "name": "analysis_date",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 6,
          "name": "analysis_time",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": 0,
          "name": "report_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 4,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_reports_recipient_recent_snapshot\n        ON reports(recipient_id, analysis_date DESC, analysis_time DESC, report_id DESC)\n    "
    },
    {
      "seq": 3,
      "name": "idx_reports_recipient_analysis_report",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 14,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 2,
          "name": "analysis_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 0,
          "name": "report_id",
          "desc": 1,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_reports_recipient_analysis_report\n        ON reports(recipient_id, analysis_id, report_id DESC)\n    "
    },
    {
      "seq": 4,
      "name": "idx_reports_recipient_status_expiry",
      "unique": 0,
      "origin": "c",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 14,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 4,
          "name": "sender_status",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": 13,
          "name": "expires_at",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 3,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE INDEX idx_reports_recipient_status_expiry\n        ON reports(recipient_id, sender_status, expires_at)\n    "
    },
    {
      "seq": 5,
      "name": "idx_reports_recipient_report_number",
      "unique": 1,
      "origin": "c",
      "partial": 1,
      "columns": [
        {
          "seqno": 0,
          "cid": 14,
          "name": "recipient_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 1,
          "name": "report_number",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": "CREATE UNIQUE INDEX idx_reports_recipient_report_number\n        ON reports(recipient_id, report_number)\n        WHERE recipient_id IS NOT NULL AND report_number > 0\n    "
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "report_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "idx_reports_recipient_report_number",
      "columns": [
        "recipient_id",
        "report_number"
      ],
      "duplicate_groups": 0,
      "partial": 1
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[
  {
    "type": "trigger",
    "name": "delete_reports_confidence_history",
    "tbl_name": "reports",
    "sql": "CREATE TRIGGER delete_reports_confidence_history\n            AFTER DELETE ON reports BEGIN DELETE FROM confidence_history\n            WHERE entity_table = 'reports' AND entity_id = OLD.report_id; END"
  },
  {
    "type": "trigger",
    "name": "enforce_reports_confidence_insert",
    "tbl_name": "reports",
    "sql": "CREATE TRIGGER enforce_reports_confidence_insert\n                BEFORE INSERT ON reports BEGIN \n            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')\n                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100\n                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;\n            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0\n                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0\n                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0\n                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;\n            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1\n                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;\n            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'\n                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;\n            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1\n                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;\n            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')\n                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'\n                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)\n                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)\n                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;\n         END"
  },
  {
    "type": "trigger",
    "name": "enforce_reports_confidence_update",
    "tbl_name": "reports",
    "sql": "CREATE TRIGGER enforce_reports_confidence_update\n                BEFORE UPDATE ON reports BEGIN \n            SELECT CASE WHEN typeof(NEW.confidence_score) NOT IN ('integer', 'real')\n                OR NEW.confidence_score < 0 OR NEW.confidence_score > 100\n                THEN RAISE(ABORT, 'confidence_score must be a number from 0 to 100') END;\n            SELECT CASE WHEN typeof(NEW.confidence_method) != 'text' OR length(trim(NEW.confidence_method)) = 0\n                OR typeof(NEW.confidence_explanation) != 'text' OR length(trim(NEW.confidence_explanation)) = 0\n                OR typeof(NEW.confidence_calibration_status) != 'text' OR length(trim(NEW.confidence_calibration_status)) = 0\n                THEN RAISE(ABORT, 'confidence metadata is mandatory') END;\n            SELECT CASE WHEN json_valid(NEW.confidence_components) IS NOT 1\n                THEN RAISE(ABORT, 'confidence_components must be valid JSON') END;\n            SELECT CASE WHEN json_type(NEW.confidence_components) != 'object'\n                THEN RAISE(ABORT, 'confidence_components must be a JSON object') END;\n            SELECT CASE WHEN json_valid(NEW.analysis_result) IS NOT 1\n                THEN RAISE(ABORT, 'analysis_result must contain confidence JSON') END;\n            SELECT CASE WHEN json_type(NEW.analysis_result, '$.confidence_assessment.score') NOT IN ('integer','real')\n                OR json_type(NEW.analysis_result, '$.confidence_components') IS NOT 'object'\n                OR json_type(NEW.analysis_result, '$.confidence_assessment.components') IS NOT 'object'\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_score') IS NOT NEW.confidence_score\n                OR json_extract(NEW.analysis_result, '$.confidence_method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.method') IS NOT NEW.confidence_method\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.explanation') IS NOT NEW.confidence_explanation\n                OR json_extract(NEW.analysis_result, '$.confidence_assessment.calibration_status') IS NOT NEW.confidence_calibration_status\n                OR json(json_extract(NEW.analysis_result, '$.confidence_components')) IS NOT json(NEW.confidence_components)\n                OR json(json_extract(NEW.analysis_result, '$.confidence_assessment.components')) IS NOT json(NEW.confidence_components)\n                THEN RAISE(ABORT, 'saved confidence must match its validated score and metadata') END;\n         END"
  },
  {
    "type": "trigger",
    "name": "invalidate_report_list_index",
    "tbl_name": "reports",
    "sql": "CREATE TRIGGER invalidate_report_list_index\n        AFTER UPDATE OF analysis_result, content_analyzed, threat_category, risk_level, explanation, sender_status ON reports\n        BEGIN DELETE FROM report_list_index WHERE report_id = NEW.report_id; END"
  }
]
```

## sqlite_sequence

Rows: 6. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| name |  | 0 | False | None | 0 | 0 |
| seq |  | 0 | False | None | 0 | 1 |

```sql
CREATE TABLE sqlite_sequence(name,seq)
```

Foreign keys:

```json
[]
```

Indexes and key checks:

```json
{
  "indexes": [],
  "unique_key_checks": [],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## uploaded_files

Rows: 0. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| file_id | INTEGER | 1 | False | None | 0 | 0 |
| owner_id | INTEGER | 0 | True | None | 0 | 0 |
| file_path | TEXT | 0 | True | None | 0 | 0 |
| created_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |

```sql
CREATE TABLE uploaded_files (
            file_id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(user_id)
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "owner_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "file_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## user_chat_state

Rows: 6. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| user_id | INTEGER | 1 | True | None | 0 | 2 |
| chat_id | INTEGER | 2 | True | None | 0 | 3 |
| cleared_through_message_id | INTEGER | 0 | True | 0 | 0 | 2 |
| deleted_through_message_id | INTEGER | 0 | False | None | 4 | 0 |
| updated_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 0 | 0 |
| last_read_message_id | INTEGER | 0 | True | 0 | 0 | 1 |
| message_number_offset | INTEGER | 0 | True | 0 | 0 | 1 |

```sql
CREATE TABLE user_chat_state (
            user_id INTEGER NOT NULL,
            chat_id INTEGER NOT NULL,
            cleared_through_message_id INTEGER NOT NULL DEFAULT 0,
            deleted_through_message_id INTEGER,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, last_read_message_id INTEGER NOT NULL DEFAULT 0, message_number_offset INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, chat_id),
            FOREIGN KEY (user_id) REFERENCES users(user_id),
            FOREIGN KEY (chat_id) REFERENCES chats(chat_id)
        )
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "chats",
    "from": "chat_id",
    "to": "chat_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  },
  {
    "id": 1,
    "seq": 0,
    "table": "users",
    "from": "user_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "sqlite_autoindex_user_chat_state_1",
      "unique": 1,
      "origin": "pk",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 0,
          "name": "user_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": 1,
          "name": "chat_id",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 2,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "user_id",
        "chat_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_user_chat_state_1",
      "columns": [
        "user_id",
        "chat_id"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## user_security_settings

Rows: 1. AUTOINCREMENT: False.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| user_id | INTEGER | 1 | False | None | 0 | 0 |
| ai_protection_enabled | INTEGER | 0 | True | 1 | 0 | 0 |
| unknown_sender_scanning_enabled | INTEGER | 0 | True | 1 | 0 | 0 |
| security_notifications_enabled | INTEGER | 0 | True | 1 | 0 | 0 |
| updated_at | TIMESTAMP | 0 | True | CURRENT_TIMESTAMP | 0 | 0 |
| dark_mode_enabled | INTEGER | 0 | True | 1 | 0 | 0 |

```sql
CREATE TABLE user_security_settings (
            user_id INTEGER PRIMARY KEY REFERENCES users(user_id),
            ai_protection_enabled INTEGER NOT NULL DEFAULT 1 CHECK (ai_protection_enabled IN (0, 1)),
            unknown_sender_scanning_enabled INTEGER NOT NULL DEFAULT 1 CHECK (unknown_sender_scanning_enabled IN (0, 1)),
            security_notifications_enabled INTEGER NOT NULL DEFAULT 1 CHECK (security_notifications_enabled IN (0, 1)),
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        , dark_mode_enabled INTEGER NOT NULL DEFAULT 1 CHECK (dark_mode_enabled IN (0, 1)))
```

Foreign keys:

```json
[
  {
    "id": 0,
    "seq": 0,
    "table": "users",
    "from": "user_id",
    "to": "user_id",
    "on_update": "NO ACTION",
    "on_delete": "NO ACTION",
    "match": "NONE"
  }
]
```

Indexes and key checks:

```json
{
  "indexes": [],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "user_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```

## users

Rows: 4. AUTOINCREMENT: True.

| Column | Type | PK position | NOT NULL | Default | NULL rows | Duplicate excess rows |
| --- | --- | ---: | --- | --- | ---: | ---: |
| user_id | INTEGER | 1 | False | None | 0 | 0 |
| name | TEXT | 0 | True | None | 0 | 0 |
| username | TEXT | 0 | True | None | 0 | 0 |
| password_hash | TEXT | 0 | True | None | 0 | 0 |
| created_at | TIMESTAMP | 0 | False | CURRENT_TIMESTAMP | 1 | 0 |
| is_active | INTEGER | 0 | True | 1 | 0 | 2 |

```sql
CREATE TABLE users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        , is_active INTEGER NOT NULL DEFAULT 1)
```

Foreign keys:

```json
[]
```

Indexes and key checks:

```json
{
  "indexes": [
    {
      "seq": 0,
      "name": "sqlite_autoindex_users_1",
      "unique": 1,
      "origin": "u",
      "partial": 0,
      "columns": [
        {
          "seqno": 0,
          "cid": 2,
          "name": "username",
          "desc": 0,
          "coll": "BINARY",
          "key": 1
        },
        {
          "seqno": 1,
          "cid": -1,
          "name": null,
          "desc": 0,
          "coll": "BINARY",
          "key": 0
        }
      ],
      "sql": null
    }
  ],
  "unique_key_checks": [
    {
      "source": "PRIMARY KEY",
      "columns": [
        "user_id"
      ],
      "duplicate_groups": 0,
      "null_key_rows": 0
    },
    {
      "source": "sqlite_autoindex_users_1",
      "columns": [
        "username"
      ],
      "duplicate_groups": 0,
      "partial": 0
    }
  ],
  "not_null_violations": {}
}
```

Triggers:

```json
[]
```
