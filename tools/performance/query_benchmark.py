"""Measure the same isolated dataset, including message-reader connection count."""
import argparse
import inspect
import json
from pathlib import Path
import statistics
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=Path, required=True)
parser.add_argument('--database', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
workspace = Path(__file__).resolve().parents[2]
if workspace not in args.database.resolve().parents or args.database.name != 'e2e.db':
    raise ValueError('Only isolated benchmark databases are accepted')
sys.path.insert(0, str(args.source.resolve()))
from backend import database
database.DATABASE_NAME = str(args.database.resolve())
from backend import main

original = main.get_connection
connections = 0
def counted(*a, **kw):
    global connections
    connections += 1
    return original(*a, **kw)
main.get_connection = counted
results = []
for index in range(10):
    connections = 0
    start = time.perf_counter()
    kwargs = {'limit': 50} if 'limit' in inspect.signature(main.get_messages).parameters else {}
    value = main.get_messages(1, current_user={'user_id': 1}, **kwargs)
    results.append({'ms': (time.perf_counter() - start) * 1000, 'connections': connections, 'rows': len(value['messages'])})
connection = original()
plan = [dict(row) for row in connection.execute('EXPLAIN QUERY PLAN SELECT * FROM messages WHERE chat_id=1 AND message_id<500 ORDER BY message_id DESC LIMIT 50')]
query_samples = []
for _ in range(100):
    start = time.perf_counter()
    connection.execute('SELECT * FROM messages WHERE chat_id=1 AND message_id<500 ORDER BY message_id DESC LIMIT 50').fetchall()
    query_samples.append((time.perf_counter()-start)*1000)
result = {'recent_message_reader': results, 'reader_median_ms': statistics.median(r['ms'] for r in results),
          'query_plan': plan, 'raw_query_median_ms': statistics.median(query_samples),
          'journal_mode': connection.execute('PRAGMA journal_mode').fetchone()[0]}
connection.close()
args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
print(json.dumps(result))
