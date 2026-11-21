// ============================================================
// USER
// ============================================================

export interface User {
  user_id: number;
  username: string;
  name?: string;
  email?: string;
  created_at?: string;
}

// ============================================================
// AUTHENTICATION
// ============================================================

export interface AuthResponse {
  message?: string;

  user_id?: number;

  username?: string;

  name?: string;

  email?: string;

  access_token?: string;

  token_type?: string;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface RegisterRequest {
  name?: string;
  username: string;
  password: string;
}

// ============================================================
// CONTACTS
// ============================================================

export interface Contact {
  user_id: number;
  name?: string;
  username?: string;
  saved_at?: string;
}

export interface AddContactRequest {
  user_id: number;
  contact_user_id: number;
}

// ============================================================
// CHAT
// ============================================================

export interface ChatCreateRequest {
  user1_id: number;
  user2_id: number;
}

export interface ChatCreateResponse {
  message: string;
  chat_id: number;
}

export interface Chat {
  chat_id: number;

  participant_id?: number;

  participant_name?: string;

  participant_username?: string;

  participant_active?: boolean;

  classification?: 'saved_contact' | 'unknown_sender';

  last_message?: string;

  last_message_time?: string;

  latest_incoming?: {
    message_id: number;
    message_text: string;
    attachment_name?: string | null;
    attachment_type?: string | null;
    sent_at?: string | null;
    preview_truncated?: boolean;
  } | null;

  unread_count?: number;
}

// ============================================================
// MESSAGE TYPES
// ============================================================

export type MessageType =
  | 'text'
  | 'image'
  | 'file'
  | 'pdf'
  | 'document';

// ============================================================
// ATTACHMENT
// ============================================================

export interface Attachment {
  attachment_id?: number;

  file_name: string;

  file_type: string;

  file_size?: number;

  file_url?: string;

  attachment_path?: string;
}

// ============================================================
// MESSAGE
// ============================================================

export interface Message {
  message_id: number;

  message_number?: number;

  chat_id: number;

  sender_id: number;

  sender_username?: string;

  // Actual backend field
  message_text: string;

  // Optional frontend aliases
  receiver_id?: number;

  content?: string;

  message_type?: MessageType;

  attachment?: Attachment;

  attachment_type?: string;

  attachment_path?: string;

  url?: string;

  sent_at?: string;

  timestamp?: string;

  created_at?: string;

  is_own?: boolean;

  sender_status?:
    | 'saved_contact'
    | 'unknown_sender';

  analysis?: AIAnalysis;
}

export type AnalysisProgressStageStatus =
  | 'pending'
  | 'running'
  | 'waiting'
  | 'completed'
  | 'warning'
  | 'failed'
  | 'skipped'
  | 'unavailable';

export interface AnalysisProgressStage {
  id: string;
  label: string;
  detail?: string;
  status: AnalysisProgressStageStatus;
}

export interface AnalysisProgressJob {
  job_id: string;
  message_id: number;
  message_number?: number | null;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'unsupported' | 'timeout' | 'failed' | 'cancelled' | 'deleted';
  current_stage_id: string | null;
  current_stage: string | null;
  stages: AnalysisProgressStage[];
  completed_stages: number;
  total_stages: number;
  progress_percent: number;
  error: string | null;
  elapsed_seconds?: number | null;
}

export interface AnalysisProgressSnapshot {
  request_id: string;
  revision?: number;
  chat_id: number;
  waiting_message_id?: number | null;
  waiting_message_number?: number | null;
  status: 'running' | 'completed' | 'completed_with_warnings' | 'failed' | 'cancelled';
  phase: 'loading_messages' | 'checking_sender' | 'analyzing' | 'completed' | 'completed_with_warnings' | 'failed' | 'cancelled';
  message: string;
  jobs: AnalysisProgressJob[];
}

// ============================================================
// SEND MESSAGE
// ============================================================

export interface SendMessageRequest {
  chat_id: number;

  sender_id: number;

  recipient_id: number;

  message_text: string;
}

// ============================================================
// GET MESSAGES
// ============================================================

export interface MessagesResponse {
  chat_id: number;

  messages: Message[];
}

// ============================================================
// FILE UPLOAD
// ============================================================

export interface UploadResponse {
  message: string;

  filename: string;

  stored_filename: string;
}

// ============================================================
// SEND ATTACHMENT
// ============================================================

export interface SendAttachmentResponse {
  message: string;

  message_id: number;

  filename: string;

  stored_filename: string;

  attachment_type: string;

  attachment_path: string;

  attachment_url: string;

  sent_at: string;
}

// ============================================================
// THREAT CATEGORIES
// ============================================================

export type ThreatCategory =
  | 'No Threat Detected'
  | 'Phishing'
  | 'Scam/Fraud'
  | 'Impersonation'
  | 'Suspicious Link'
  | 'Suspicious File'
  | 'Social Engineering'
  | 'Credential Theft'
  | 'Other Suspicious Communication'
  | string;

// ============================================================
// RISK LEVEL
// ============================================================

export type RiskLevel =
  | 'Low'
  | 'Medium'
  | 'High'
  | 'Critical'
  | 'Undetermined'
  | string;

export interface ThreatAssessment {
  outcome: 'No Threat Detected' | 'Threat Detected' | 'Unable to Determine';
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical' | 'Undetermined';
  recommended_action: string;
  method: string;
  method_version: string;
  analysis_status: string;
  scope?: string;
  inspection_scope?: string;
  attachment_safety?: string;
  compromise_confirmed?: boolean;
  explanation?: string;
  reason_code?: string;
}

export interface ConfidenceAssessment {
  score: number;
  display: string;
  status: 'scored' | 'insufficient_evidence';
  method: string;
  calibration_status?: string;
  evidence_count?: number;
  evidence_quality?: string;
  analysis_completion_status?: string;
  components?: Record<string, unknown>;
  explanation: string;
  criteria: {
    direct_deterministic_support: boolean;
    independent_cross_source_corroboration: boolean;
    direct_finding_count: number;
    independent_source_count: number;
    cross_source_match_count: number;
    deterministic_support_scope?: string;
    threat_assessment_supported?: boolean;
    threat_supporting_finding_count?: number;
    highest_supported_severity?: string | null;
  };
  interpretation: string;
}

export interface ConfidenceScoreFields {
  confidence_score?: number;
  confidence_method?: string;
  confidence_explanation?: string;
  confidence_calibration_status?: string;
  confidence_components?: Record<string, unknown>;
}

// ============================================================
// URL ANALYSIS
// ============================================================

export interface URLAnalysis {
  url: string;

  domain: string;

  uses_https: boolean;

  domain_is_ip: boolean;

  is_reserved_test_domain?: boolean;

  brand_impersonation_suspected?: string[];

  url_length: number;

  suspicious_path_terms: string[];

  risk_indicators: string[];
}

// ============================================================
// FILE ANALYSIS
// ============================================================

export interface FileAnalysis {
  [key: string]: unknown;
}

// ============================================================
// CREDENTIAL REQUEST EVIDENCE
// ============================================================

export interface CredentialRequestEvidence {
  credential_request_detected: boolean;

  credential_request_types: string[];

  urgency_indicators: boolean;

  financial_information_request_detected?: boolean;

  financial_information_request_types?: string[];
}

// ============================================================
// CROSS EVIDENCE VERIFICATION
// ============================================================

export interface CrossVerification {
  evidence_sources: string[];

  cross_evidence_matches: string[];

  findings: string[];

  normalized_evidence?: NormalizedEvidenceRecord[];

  finding_count?: number;

  finding_count_definition?: 'unique_normalized_evidence_id' | string;

  credential_request_evidence:
    CredentialRequestEvidence;

  cross_evidence_detected: boolean;
}

export interface NormalizedEvidenceRecord {
  id: string;
  kind: string;
  source: string;
  extraction_method: string;
  matched_evidence: string;
  observation_scope?: string;
  observation_scopes?: string[];
  independent_observation?: boolean;
  provenance: Array<{
    source: string;
    extraction_method: string;
    file_name?: string;
    file_sha256?: string;
  }>;
  explanation?: string;
  severity?: string;
  rule_id?: string;
  recorded_severity?: string[];
}

// ============================================================
// CONSISTENCY CHECK
// ============================================================

export interface ConsistencyCheck {
  is_consistent: boolean;

  warnings: string[];

  checks: Array<{
    check: string;
    passed: boolean;
  }>;
}

// ============================================================
// AI ANALYSIS
// ============================================================

export interface ProvisionalModelAssessment {
  claims_status: 'unverified_model_interpretation';
  source: 'local_model_before_evidence_mapping';
  threat_category: ThreatCategory;
  risk_level: RiskLevel;
  evidence: string[];
  explanation: string;
  recommended_action: string;
}

export interface AIAnalysis extends ConfidenceScoreFields {
  deterministic_analysis_status?: string;
  model_verification_status?: string;
  provisional_model_assessment?: ProvisionalModelAssessment;
  llm_content_coverage?: Record<string, unknown>;
  refresh_attempt?: AnalysisRefreshAttempt;
  analysis_id?: number;

  report_id?: number | null;

  analysis_status?: 'complete' | 'incomplete' | 'failed';

  processing_status?: 'completed' | 'completed_with_warnings' | 'partial' | 'unsupported' | 'failed';

  processing_stages?: AnalysisProgressStage[];

  processing_errors?: string[];

  processing_warnings?: string[];

  analysis_limitations?: string[];

  deterministic_findings?: string[];

  report_metadata?: Record<string, unknown>;

  threat_assessment?: ThreatAssessment;

  confidence_assessment?: ConfidenceAssessment;

  confidence_status?: 'scored' | 'not_calibrated' | 'calibrated';

  threat_category?: ThreatCategory;

  model_threat_category?: ThreatCategory;

  model_risk_level?: RiskLevel;

  risk_level?: RiskLevel;

  confidence?: number | null;

  evidence?: string[];

  evidence_items?: AnalysisEvidenceItem[];

  source_evidence?: Record<string, unknown>;

  technical_error?: string;

  raw_response_excerpt?: string;

  explanation?: string;

  recommended_action?: string;

  detected_urls?: string[];

  url_analysis?: URLAnalysis[];

  cross_verification?: CrossVerification;

  consistency_check?: ConsistencyCheck;

  credential_request_evidence?:
    CredentialRequestEvidence;

  file_analysis?: FileAnalysis | null;

  is_analyzed?: boolean;

  is_threat?: boolean;

  analyzed_at?: string;
}

export interface AnalysisEvidenceItem {
  source: string;
  text: string;
  kind: 'deterministic' | 'local_ai' | 'reported';
}

// ============================================================
// COMPLETE SECURITY ANALYSIS
// ============================================================

export interface SecurityAnalysisResult extends ConfidenceScoreFields {
  technical_error?: string;
  deterministic_analysis_status?: string;
  model_verification_status?: string;
  refresh_attempt?: AnalysisRefreshAttempt;
  analysis_status?: 'completed' | 'completed_with_warnings' | 'partial' | 'unsupported' | 'failed';

  processing_stages?: AnalysisProgressStage[];

  processing_errors?: string[];

  processing_warnings?: string[];

  analysis_limitations?: string[];

  deterministic_findings?: string[];

  report_metadata?: Record<string, unknown>;

  threat_assessment?: ThreatAssessment;

  confidence_assessment?: ConfidenceAssessment;

  file_analysis: FileAnalysis | null;

  evidence: {
    message_text?: string;

    image_text?: string;

    pdf_text?: string;

    document_text?: string;

    spreadsheet_text?: string;

    presentation_text?: string;

    detected_urls: string[];

    url_analysis: URLAnalysis[];

    file_analysis?: FileAnalysis | null;

    cross_verification?: CrossVerification;
  };

  cross_verification: CrossVerification;

  llm_analysis: AIAnalysis;

  consistency_check: ConsistencyCheck;
}

export interface AnalysisRefreshAttempt {
  status: string;
  failed_stage?: string;
  error?: string;
  attempted_at?: string;
  preserved_previous_result?: boolean;
}

// ============================================================
// SECURITY REPORT
// ============================================================

export interface SecurityReport extends ConfidenceScoreFields {
  report_id: number;

  report_number?: number;

  analysis_id: number;

  message_id?: number | null;

  sender_id: number;

  sender_status:
    | 'saved_contact'
    | 'unknown_sender';

  analysis_date: string;

  analysis_time: string;

  content_analyzed: string;

  threat_category: ThreatCategory;

  risk_level: RiskLevel;

  evidence: string[];

  explanation: string;

  recommended_action?: string;

  expires_at: string;

  analysis_status?: 'completed' | 'completed_with_warnings' | 'partial' | 'unsupported' | 'failed';

  analysis_result?: SecurityAnalysisResult | null;

  threat_assessment?: ThreatAssessment;

  confidence_assessment?: ConfidenceAssessment;

  report_metadata?: Record<string, unknown>;

  processing_warnings?: string[];

  analysis_limitations?: string[];

  deterministic_findings?: string[];

  created_at?: string;
}

// ============================================================
// REPORTS RESPONSE
// ============================================================

export interface ReportsResponse {
  count: number;

  reports: SecurityReport[];
}

export interface ReportPage extends ReportsResponse {
  total_count: number;
  next_offset: number | null;
  next_cursor?: string | null;
  numbering_revision?: string | null;
}

// ============================================================
// HEALTH
// ============================================================

export interface HealthStatus {
  status: string;

  database?: string;

  ai_engine?: string;

  model?: string;

  ollama_status?: string;

  ollama_service_status?: 'connected' | 'unavailable';

  model_status?: 'available' | 'missing' | 'unavailable';

  inference_status?: 'ready' | 'not_checked' | 'failed' | string;

  version?: string;
}

export interface SecurityCenterActivity {
  activity_id: string;
  status: 'queued' | 'running' | 'completed' | 'partial' | 'unsupported' | 'timeout' | 'failed' | 'cancelled' | 'deleted' | string;
  occurred_at: string;
  analysis_id: number | null;
  report_id: number | null;
  message_id: number | null;
  chat_id: number | null;
  content_analyzed: string;
  filename: string | null;
  content_type: string | null;
  threat_category: string;
  risk_level: RiskLevel;
  outcome: ThreatAssessment['outcome'] | null;
  threat_outcome: ThreatAssessment['outcome'] | null;
  analysis_status: string;
  warnings: string[];
  explanation: string | null;
  summary: string | null;
  error: string | null;
}

export interface SecurityCenterJob extends Omit<AnalysisProgressJob, 'progress_percent'> {
  chat_id: number;
  progress_percent: number | null;
}

export interface SecurityCenterTrendBucket {
  date: string;
  reports: number;
  threats: number;
  threat_messages: number;
  high_risk_messages: number;
  unknown_senders: number;
}

export interface SecurityCenterSummary {
  unknown_senders: number;
  threat_reports: number;
  threat_messages: number;
  high_risk_reports: number;
  high_risk_messages: number;
  reports: number;
  unknown_sender_analyses: number;
  report_retention_days: number;
  recent_activity: SecurityCenterActivity[];
  active_jobs: SecurityCenterJob[];
  active_job_count: number;
  trend_buckets: SecurityCenterTrendBucket[];
  last_successful_ai_analysis: string | null;
}

// ============================================================
// TOAST
// ============================================================

export interface ToastMessage {
  id: string;

  type:
    | 'success'
    | 'error'
    | 'warning'
    | 'info';

  message: string;

  duration?: number;
}

// ============================================================
// APPLICATION SETTINGS
// ============================================================

export interface AppSettings {
  aiSecurityProtection: boolean;

  unknownSenderScanning: boolean;

  savedContactAnalysis: boolean;

  notifications: boolean;

  darkMode: boolean;
}

export interface SecurityPreferences {
  ai_protection_enabled: boolean;
  unknown_sender_scanning_enabled: boolean;
  saved_contact_analysis_enabled: false;
  security_notifications_enabled: boolean;
  dark_mode_enabled: boolean;
  saved_contact_analysis_supported: false;
  updated_at: string | null;
}
