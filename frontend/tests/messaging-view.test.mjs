import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/messagingView.ts', import.meta.url), 'utf8');
const code = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
}).outputText;
const { attachmentKind, filterConversations, messagingTimestamp, messageSearchIds } =
  await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);

const conversation = (extra = {}) => ({
  chat_id: 7, participant_id: 901, participant_name: 'Unverified Profile',
  participant_username: 'unverified-handle', classification: 'unknown_sender',
  last_message: 'My outgoing reply', latest_incoming: {
    message_id: 317, message_text: 'Please review the invoice', attachment_name: 'Quarterly Report.PDF',
    attachment_type: 'application/pdf', sent_at: '2026-10-24 10:00:00',
  }, ...extra,
});

test('attachment filters recognize MIME metadata and filename fallbacks without treating files as plain messages', () => {
  const cases = [
    [undefined, undefined, 'message'], [null, null, 'message'],
    ['report.PDF', '', 'pdf'], ['download', 'application/pdf', 'pdf'],
    ['photo.JPEG', null, 'image'], ['download', 'IMAGE/WEBP', 'image'],
    ['review.docx', null, 'document'], ['legacy.RTF', null, 'document'],
    ['sheet.xlsx', null, 'document'], ['download', 'application/vnd.oasis.opendocument.text', 'document'],
    ['notes.TXT', null, 'text'], ['records.JSON', null, 'text'],
    ['download', 'text/csv', 'text'], ['package.zip', 'application/zip', 'file'],
    ['installer.exe', null, 'file'], ['download', 'application/octet-stream', 'file'],
  ];
  for (const [filename, mime, expected] of cases) assert.equal(attachmentKind(filename, mime), expected, `${filename} / ${mime}`);
});

test('unknown-sender searches expose stable IDs and incoming evidence while excluding unverified profiles and outgoing text', () => {
  const chat = conversation();
  for (const query of [' 901 ', 'INVOICE', 'quarterly report', 'unknown sender']) {
    assert.deepEqual(filterConversations([chat], query, 'all', true), [chat]);
  }
  for (const query of ['Unverified Profile', 'unverified-handle', 'outgoing reply']) {
    assert.deepEqual(filterConversations([chat], query, 'all', true), []);
  }
  assert.deepEqual(filterConversations([chat], '', 'pdf', true), [chat]);
  assert.deepEqual(filterConversations([chat], '', 'image', true), []);
});

test('saved-contact searches retain names and usernames and combine search with incoming attachment filters', () => {
  const chat = conversation({ classification: 'saved_contact', participant_name: 'Alice Example', participant_username: 'alice', participant_id: 17 });
  for (const query of ['ALICE EXAMPLE', 'alice', '17', 'outgoing reply']) {
    assert.deepEqual(filterConversations([chat], query, 'pdf'), [chat]);
  }
  assert.deepEqual(filterConversations([chat], 'alice', 'image'), []);
  assert.deepEqual(filterConversations([chat], 'missing person'), []);
});

test('conversations with no incoming messages filter as messages and keep their original order', () => {
  const chats = [conversation({ chat_id: 2, latest_incoming: null }), conversation({ chat_id: 1, latest_incoming: undefined })];
  assert.deepEqual(filterConversations(chats, '   ', 'message', true), chats);
  assert.deepEqual(filterConversations(chats, '', 'pdf', true), []);
  assert.deepEqual(filterConversations(chats, 'quarterly', 'all', true), []);
  assert.deepEqual(chats.map((chat) => chat.chat_id), [2, 1]);
});

test('message timestamps normalize SQLite IST, explicit offsets, and UTC across midnight', () => {
  const expected = messagingTimestamp('2026-10-24 00:15:00', true);
  assert.equal(expected, messagingTimestamp('2026-10-23T18:45:00Z', true));
  assert.equal(expected, messagingTimestamp('2026-10-24T00:15:00+05:30', true));
  assert.equal(expected, messagingTimestamp('2026-10-24T00:15:00+0530', true));
  assert.match(expected, /24 Oct/);
  assert.match(expected, /12:15 am/i);
  for (const value of [undefined, null, '', 'invalid timestamp']) assert.equal(messagingTimestamp(value), '');
});

test('message search returns persistent message IDs in timeline order for text and attachment matches', () => {
  const messages = [
    { message_id: 901, message_number: 1, content: 'Invoice review', message_text: 'Invoice review' },
    { message_id: 317, message_number: 2, message_text: 'Second INVOICE' },
    { message_id: 1004, message_number: 3, attachment: { file_name: 'Invoice.PDF' } },
    { message_id: 82, message_number: 4, content: 'Unrelated message' },
  ];
  assert.deepEqual(messageSearchIds(messages, '  invoice '), [901, 317, 1004]);
  assert.deepEqual(messageSearchIds(messages, 'invoice.pdf'), [1004]);
  assert.deepEqual(messageSearchIds(messages, '  '), []);
  assert.deepEqual(messageSearchIds(messages, 'missing'), []);
  assert.deepEqual(messages.map((message) => message.message_id), [901, 317, 1004, 82]);
});
