# API Endpoint Inventory

All paths below are defined directly on the FastAPI app in backend/main.py. No separate router module was found. Auth means a valid bearer JWT is required. Authenticated handlers also apply participant/owner checks where relevant. Invalid Pydantic bodies normally return 422.

| Method and path | Purpose and request | Response shape | Frontend caller | Backend handler and tables | Auth and route-specific errors |
|---|---|---|---|---|---|
| GET / | Root informational response; no request body | message, project, ai_engine | healthService root helper, if invoked | home; none | Public; no health probe is performed here |
| GET /health | Database and local Ollama readiness probe | status, database, ai_engine, ollama_status, model | healthService.checkHealth; useHealthCheck | health_check; reads SQLite and local Ollama status | Public; 500 includes exception detail |
| POST /register | JSON: name optional, username, password (8+ chars and at most 72 UTF-8 bytes) | message, username | authService.register from Register page | register_user; users | Public; 400 username exists; 422 validation |
| POST /login | JSON: username, password | message, user_id, username, access_token, token_type | authService.login from Login page | login_user; users | Public; 401 invalid credentials |
| POST /contacts/add | JSON: user_id, contact_user_id | message | contactService.addContact | add_contact; users, contacts | Auth; 400 self/duplicate; 404 missing user |
| GET /contacts/{user_id} | Path user_id must match authenticated user | user_id, contacts[] | contactService.getContacts | get_contacts; users, contacts | Auth; 403 mismatched user |
| DELETE /contacts/remove | JSON: user_id, contact_user_id | message | contactService.removeContact | remove_contact; contacts | Auth; 403 mismatched user; 404 absent relationship |
| GET /chats | No body | user_id, chats[] with participant, latest-message and unread metadata | chatService.getChats | get_chats; chats, users, messages, user_chat_state | Auth |
| POST /chats/create | JSON: user1_id, user2_id | message, chat_id | chatService.createChat | create_chat; users, chats | Auth; 400 self-chat; 404 inactive/missing participants |
| GET /chats/{chat_id} | Query user_id, must match authenticated user | chat_id, participant identity/status, classification | chatService.getChat | get_chat_details; chats, users, contacts | Auth; 403 nonparticipant; 404 chat |
| DELETE /reports/{report_id} | Path report_id | message, deleted_count | reportService.deleteReport | delete_report; reports | Auth and recipient ownership; 404 unavailable report |
| DELETE /reports | No body | message, deleted_count | reportService.deleteAllReports | delete_all_reports; reports | Auth; only current user’s reports |
| POST /chats/{chat_id}/read | JSON optional: through_message_id | chat_id, last_read_message_id | chatService.markChatRead | mark_chat_read; chats, messages, user_chat_state | Auth and participant; 400 watermark not in chat or negative; 404 chat |
| DELETE /chats/{chat_id}/messages | Path chat_id | message plus visibility watermark fields | chatService.clearChat | clear_chat_history; chats, messages, user_chat_state, analysis_jobs | Auth and participant; 403 nonparticipant; 404 chat |
| DELETE /chats/{chat_id} | Path chat_id | message plus hidden watermark fields | chatService.deleteChat | hide_chat; chats, messages, user_chat_state, analysis_jobs | Auth and participant; 403 nonparticipant; 404 chat |
| DELETE /account | JSON: password confirmation | message, files_removed, files_removal_pending | accountService.deleteAccount | delete_account; users, contacts, user_chat_state, reports, ai_analysis, uploaded_files | Auth; 403 password confirmation failed; 404 inactive/missing account |
| POST /messages/send | JSON: chat_id, sender_id, recipient_id, message_text, optional client_message_id UUID | message, message_id, sent_at | chatService.sendMessage | send_message; messages, chats, contacts, analysis_jobs, user_chat_state | Auth as sender; 400 participants/duplicate-key mismatch, 403 sender mismatch, 404 chat |
| GET /messages/{chat_id} | Path chat_id; frontend adds analyze=false, but handler has no analyze parameter and always returns a snapshot | chat_id, messages[] including message_id, message_number, sender_status, attachment reference, receiver analysis when authorized | chatService.getMessages | get_messages; messages, chats, users, contacts, ai_analysis, user_chat_state | Auth and participant; 403 nonparticipant; 404 chat |
| POST /messages/{message_id}/analysis/refresh | Path message_id; optional X-Analysis-Request-ID UUID | message fields plus ai_analysis | chatService.refreshAnalysis | refresh_message_analysis; messages, chats, contacts, analysis_jobs, ai_analysis, reports | Auth; 400 invalid request ID; 403 sender/outsider; 404 message; 409 saved contact |
| GET /analysis-progress/{request_id} | Path request_id UUID for the current refresh-progress session | request_id, chat_id, status, phase, revision, jobs[] | chatService refresh polling | get_analysis_progress; in-memory progress only | Auth; 404 missing, expired, or another user’s session |
| GET /chats/{chat_id}/analysis-jobs | Path chat_id | request_id, chat_id, status, phase, message, jobs[] with job/message IDs, display number, stages, progress, error | chatService.getAnalysisJobs | get_chat_analysis_jobs; analysis_jobs, messages, contacts, user_chat_state, chats | Auth and participant; 403 nonparticipant; 404 chat |
| GET /attachments/{stored_filename} | Generated opaque stored filename | File stream; inline for supported image MIME types, otherwise attachment download | chatService attachment download through apiBlob | get_attachment; messages, chats, uploads/files | Auth and chat participant; 404 for invalid name, nonparticipant, or missing file |
| POST /upload | multipart file | message, filename, stored_filename | uploadService.uploadFile helper | upload_file; uploaded_files, uploads/files | Auth; 413 over configured upload cap |
| POST /messages/send-attachment | multipart chat_id, sender_id, recipient_id, message_text, optional client_message_id, file | message_id, sent_at, filename, stored_filename/attachment URL fields | chatService.sendAttachment | send_attachment_message; messages, chats, contacts, analysis_jobs, user_chat_state, uploads/files | Auth as sender; 400/403 participant errors, 404 chat, 413 over cap |

### Common behavior

- Protected handlers depend on get_current_user in backend/auth.py. Invalid/missing/expired bearer tokens return 401.
- SQLite calls use bound parameters for user-controlled values in the inspected handlers.
- Error bodies use FastAPI’s detail field. Some database/model exceptions are logged; /health can return the exception string.
- GET /reports runs expired-report cleanup before retrieving rows, so it may delete expired report rows as part of a GET. It filters by authenticated recipient and unknown-sender status, and returns a saved report snapshot with ai_analysis as a fallback.
- Reports are exported in the browser as printable HTML from Reports.tsx. There is no backend report-export endpoint.
- Automatic analysis is triggered by successful message-send routes, not by GET /messages. Saved-contact messages do not create automatic jobs.

### Route definitions

Function ranges are included for source navigation and refer to the audited working tree:

- GET /: home, backend/main.py 2288–2294
- GET /health: health_check, 2302–2325
- GET /reports: get_reports, 2333–2436
- POST /register: register_user, 2444–2495
- POST /login: login_user, 2503–2550
- POST /contacts/add: add_contact, 2558–2649
- GET /contacts/{user_id}: get_contacts, 2657–2688
- DELETE /contacts/remove: remove_contact, 2696–2730
- GET /chats: get_chats, 2738–2856
- POST /chats/create: create_chat, 2864–2976
- GET /chats/{chat_id}: get_chat_details, 2984–3067
- DELETE /reports/{report_id}: delete_report, 3071–3094
- DELETE /reports: delete_all_reports, 3098–3113
- POST /chats/{chat_id}/read: mark_chat_read, 3117–3211
- DELETE /chats/{chat_id}/messages: clear_chat_history, 3215–3234
- DELETE /chats/{chat_id}: hide_chat, 3238–3257
- DELETE /account: delete_account, 3261–3302
- POST /messages/send: send_message, 3311–3526
- GET /messages/{chat_id}: get_messages, 3535–3697
- POST /messages/{message_id}/analysis/refresh: refresh_message_analysis, 3701–3867
- GET /analysis-progress/{request_id}: get_analysis_progress, 3871–3885
- GET /chats/{chat_id}/analysis-jobs: get_chat_analysis_jobs, 3889–4006
- GET /attachments/{stored_filename}: get_attachment, 4010–4063
- POST /upload: upload_file, 4071–4112
- POST /messages/send-attachment: send_attachment_message, 4121–4399
