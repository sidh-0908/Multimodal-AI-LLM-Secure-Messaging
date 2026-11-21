import sqlite3

connection = sqlite3.connect("database/secure_messaging.db")
connection.row_factory = sqlite3.Row

rows = connection.execute("""
SELECT
    report_id,
    analysis_id,
    sender_id,
    sender_status,
    analysis_date,
    analysis_time,
    content_analyzed,
    threat_category,
    risk_level,
    evidence,
    explanation,
    expires_at
FROM reports
ORDER BY report_id DESC
""").fetchall()

for row in rows:
    print(dict(row))

connection.close()
