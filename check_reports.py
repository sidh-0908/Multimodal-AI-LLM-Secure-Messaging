import sqlite3

connection = sqlite3.connect("database/secure_messaging.db")

rows = connection.execute("""
SELECT
    report_id,
    threat_category,
    expires_at
FROM reports
ORDER BY report_id
""").fetchall()

print(rows)

connection.close()
