"""Build an isolated, repeatable messaging workload; never open the application DB."""
import argparse
import json
from pathlib import Path
import sys

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=Path, required=True)
parser.add_argument('--artifacts', type=Path, required=True)
args = parser.parse_args()
root = Path(__file__).resolve().parents[2]
target = args.artifacts.resolve()
if root not in target.parents:
    raise ValueError('Benchmark data must remain inside the workspace')
target.mkdir(parents=True, exist_ok=True)
database_path = target / 'e2e.db'
if database_path.exists():
    raise ValueError('Refusing to replace an existing benchmark database')
sys.path.insert(0, str(args.source.resolve()))
from backend import database, auth

database.DATABASE_NAME = str(database_path)
database.initialize_database()
password = 'SyntheticPerformance2026!'
hashed = auth.hash_password(password)
connection = database.get_connection()
for number in range(1, 34):
    connection.execute('INSERT INTO users(user_id,name,username,password_hash) VALUES (?,?,?,?)',
                       (number, f'Performance user {number}', f'perf_user_{number}', hashed))
for user in (1, 2):
    connection.execute('INSERT INTO user_security_settings(user_id,ai_protection_enabled,unknown_sender_scanning_enabled) VALUES (?,0,0)', (user,))
connection.executemany('INSERT INTO contacts(user_id,contact_user_id) VALUES (?,?)', [(1, 2), (2, 1)])
for chat in range(1, 32):
    other = chat + 1
    connection.execute('INSERT INTO chats(chat_id,user1_id,user2_id) VALUES (?,1,?)', (chat, other))
    count = 600 if chat == 1 else 100
    connection.executemany('INSERT INTO messages(chat_id,message_number,sender_id,message_text,sent_at) VALUES (?,?,?,?,?)',
        [(chat, number, 1 if number % 2 else other, f'History message {number:04d} in conversation {chat}. Routine synthetic benchmark content.',
          f'2026-11-03 08:{(number // 60) % 60:02d}:{number % 60:02d}') for number in range(1, count + 1)])
for number in range(1, 201):
    saved = {'analysis_status': 'completed', 'model_verification_status': 'verified',
             'threat_assessment': {'outcome': 'No Threat Detected', 'risk_level': 'Low', 'recommended_action': 'Review Inspected Scope'},
             'llm_analysis': {'analysis_status': 'complete'}, 'report_metadata': {'filename': f'benchmark-{number}.txt'},
             'file_analysis': {'analysis_status': 'analyzed', 'category': 'document', 'extracted_text': 'Routine content. ' * 400}}
    connection.execute('''INSERT INTO reports(report_number,analysis_id,sender_id,recipient_id,sender_status,analysis_date,
        analysis_time,content_analyzed,threat_category,risk_level,evidence,explanation,expires_at,analysis_result)
        VALUES (?,?,2,1,'unknown_sender','2026-11-03','08:00:00',?,'No Threat Detected','Low','[]',?,'2099-01-01',?)''',
        (number, number, saved['file_analysis']['extracted_text'], 'Synthetic benchmark result.', json.dumps(saved)))
connection.commit()
print(json.dumps({'database': str(database_path), 'users': 33, 'chats': 31, 'messages': 3600, 'selected_chat_messages': 600}))
connection.close()
(target / 'accounts.json').write_text(json.dumps({'password': password, 'recipient': {'username': 'perf_user_1', 'user_id': 1},
    'sender': {'username': 'perf_user_2', 'user_id': 2}, 'outsider': {'username': 'perf_user_33', 'user_id': 33}, 'chat_id': 1}, indent=2), encoding='utf-8')
