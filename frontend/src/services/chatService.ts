import { apiRequest } from './api';

import type {
  AIAnalysis,
  AnalysisProgressSnapshot,
  Chat,
  Message,
  SecurityAnalysisResult,
} from '@/types';
import { normalizeConfidenceAssessment } from '@/utils/confidence';
import { formatStaticIndicatorList } from '@/utils/analysisDisplay';
import { analysisJobPollDelay, analysisProgressFingerprint } from './analysisRefresh';
import { withRequestSignal } from './sharedRequest';

const conversationReads = new Map<string, Promise<Chat[]>>();
let conversationCache: { token: string; revision: number; chats: Chat[]; expiresAt: number } | null = null;
const messagePageReads = new Map<string, Promise<MessagePage>>();
const messagePageCache = new Map<number, { token: string; page: MessagePage; expiresAt: number }>();
const readWatermarks = new Map<string, number>();
const readRequests = new Map<string, { through: number; request: Promise<void> }>();
let conversationRevision = 0;
function invalidateConversationReads(chatId?: number, messagesChanged = true) {
  conversationRevision += 1;
  conversationReads.clear();
  conversationCache = null;
  if (messagesChanged) {
    if (chatId === undefined) messagePageCache.clear();
    else messagePageCache.delete(chatId);
  }
  window.dispatchEvent(new Event('securechat:conversations-changed'));
}

type BackendAnalysis = (SecurityAnalysisResult | {
  analysis_status?: string;
  error?: string;
}) & Pick<AIAnalysis, 'analysis_id' | 'report_id' | 'analyzed_at'>;

type BackendMessage = {
  message_id: number;
  message_number?: number;
  chat_id: number;
  sender_id: number;
  sender_username?: string | null;
  message_text: string;
  attachment_type?: string | null;
  attachment_path?: string | null;
  attachment_name?: string | null;
  url?: string | null;
  sent_at: string;
  sender_status?: 'saved_contact' | 'unknown_sender';
  ai_analysis?: BackendAnalysis | null;
};

type SendMessageBackendResponse = {
  message: string;
  message_id: number;
  sent_at: string;
};

type SendAttachmentBackendResponse = {
  message?: string;
  message_id: number;
  sent_at: string;
  filename?: string;
  stored_filename?: string;
  attachment_type?: string;
  attachment_path?: string;
  attachment_url?: string;
};

type GetMessagesOptions = {
  signal?: AbortSignal;
  onProgress?: (snapshot: AnalysisProgressSnapshot) => void;
  analyze?: boolean;
  timeoutMs?: number;
  force?: boolean;
  limit?: number;
  beforeMessageId?: number;
  afterMessageId?: number;
  search?: string;
};

export interface MessagePage {
  messages: Message[];
  hasMore: boolean;
  nextBeforeMessageId: number | null;
  latestMessageId: number;
  clearedBeforeMessageId: number;
}

const ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS = 8_000;
let analysisTimeoutCache: { token: string; timeoutMs: number; expiresAt: number } | null = null;

async function analysisRequestTimeout(signal?: AbortSignal): Promise<number> {
  const token = localStorage.getItem('securechat_token') ?? '';
  if (analysisTimeoutCache?.token === token && analysisTimeoutCache.expiresAt > Date.now()) return analysisTimeoutCache.timeoutMs;
  const configuration = await apiRequest<{ analysis_request_timeout_seconds?: number }>('/settings/application',
    { method: 'GET', signal, cache: 'no-store', timeoutMs: 8_000 });
  const seconds = configuration?.analysis_request_timeout_seconds;
  // Compatibility with an older server uses the maximum supported job budget
  // plus its response margin; this remains bounded and never cuts a job short.
  const timeoutMs = typeof seconds === 'number' && Number.isSafeInteger(seconds) && seconds > 0 && seconds <= 1_830
    ? seconds * 1_000 : 1_830_000;
  analysisTimeoutCache = { token, timeoutMs, expiresAt: Date.now() + 30_000 };
  return timeoutMs;
}

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    let timer = 0;
    const stop = () => {
      window.clearTimeout(timer);
      signal.removeEventListener('abort', stop);
      resolve();
    };
    timer = window.setTimeout(() => {
      signal.removeEventListener('abort', stop);
      resolve();
    }, ms);
    signal.addEventListener('abort', stop, { once: true });
  });
}

async function pollAnalysisProgress(
  requestId: string,
  signal: AbortSignal,
  onProgress: (snapshot: AnalysisProgressSnapshot) => void,
): Promise<void> {
  let fingerprint = '';
  let unchangedPolls = 0;
  let failures = 0;
  let delayMs = 450;
  while (!signal.aborted) {
    await pause(delayMs, signal);
    if (signal.aborted) return;
    try {
      const snapshot = await apiRequest<AnalysisProgressSnapshot>(
        `/analysis-progress/${requestId}`,
        { method: 'GET', signal, cache: 'no-store', timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS },
      );
      onProgress(snapshot);
      if (snapshot.status !== 'running') return;
      const nextFingerprint = analysisProgressFingerprint(snapshot);
      unchangedPolls = nextFingerprint === fingerprint ? unchangedPolls + 1 : 0;
      fingerprint = nextFingerprint;
      failures = 0;
      delayMs = Math.min(analysisJobPollDelay(unchangedPolls), 2_500);
    } catch (error) {
      // The server may not have registered the session yet. Polling errors
      // must not turn a valid message response into a failed request.
      if (signal.aborted) return;
      if (error instanceof Error && 'statusCode' in error &&
        [401, 403, 410].includes(Number(error.statusCode))) return;
      delayMs = analysisJobPollDelay(unchangedPolls, ++failures);
    }
  }
}

function createRequestId(): string {
  if (globalThis.crypto.randomUUID) {
    return globalThis.crypto.randomUUID();
  }
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0'));
  return [
    hex.slice(0, 4).join(''),
    hex.slice(4, 6).join(''),
    hex.slice(6, 8).join(''),
    hex.slice(8, 10).join(''),
    hex.slice(10, 16).join(''),
  ].join('-');
}

/*
 * ============================================================
 * AI RESULT MAPPING
 * ============================================================
 */

function mapAIAnalysis(
  result?: BackendAnalysis | null
): AIAnalysis | undefined {
  if (!result) {
    return undefined;
  }
  const confidenceSource = result as Partial<SecurityAnalysisResult>;
  const confidenceAssessment = normalizeConfidenceAssessment(confidenceSource.confidence_assessment,
    confidenceSource.threat_assessment?.outcome, confidenceSource);
  const confidenceFields = {
    confidence: confidenceAssessment.score,
    confidence_score: confidenceAssessment.score,
    confidence_assessment: confidenceAssessment,
    confidence_method: confidenceAssessment.method,
    confidence_explanation: confidenceAssessment.explanation,
    confidence_calibration_status: confidenceAssessment.calibration_status,
    confidence_components: confidenceAssessment.components,
    confidence_status: 'scored' as const,
  };
  const identity = {
    ...confidenceFields,
    analysis_id: result.analysis_id,
    report_id: result.report_id,
    analyzed_at: result.analyzed_at,
  };

  if (!('llm_analysis' in result)) {
    return {
      ...identity,
      analysis_status: 'failed',
      processing_status: 'failed',
      threat_category: 'Unknown',
      risk_level: 'Unknown',
      evidence: [],
      explanation:
        result.error ||
        'Security analysis could not be completed.',
      recommended_action:
        'Do not open or execute this attachment until analysis completes.',
    };
  }

  const llm =
    result.llm_analysis;

  if (!llm) {
    return {
      ...identity,
      analysis_status: 'failed',
      processing_status: result.analysis_status ?? 'failed',
      threat_category: 'Unknown',
      risk_level: 'Unknown',
      evidence: [],
      explanation: 'The backend did not return a complete security assessment. Do not treat this content as cleared or safe.',
      recommended_action: 'Retry the analysis before opening or interacting with this content.',
      source_evidence: result.evidence as unknown as Record<string, unknown>,
      detected_urls: result.evidence?.detected_urls ?? [],
      url_analysis: result.evidence?.url_analysis ?? [],
      file_analysis: result.file_analysis,
      cross_verification: result.cross_verification,
      consistency_check: result.consistency_check,
      processing_stages: result.processing_stages,
      processing_errors: result.processing_errors,
      processing_warnings: result.processing_warnings,
      analysis_limitations: result.analysis_limitations,
      deterministic_findings: result.deterministic_findings,
      report_metadata: result.report_metadata,
    };
  }

  const deterministicEvidence: NonNullable<AIAnalysis['evidence_items']> = [];
  const addDeterministic = (
    source: string,
    text: string | undefined,
    kind: NonNullable<AIAnalysis['evidence_items']>[number]['kind'] = 'deterministic',
  ) => {
    if (text?.trim()) {
      const normalizedText = text.trim().replace(/\s+/g, ' ');
      const key = normalizedText.toLocaleLowerCase();
      const existing = deterministicEvidence.find(
        (item) => item.text.trim().replace(/\s+/g, ' ').toLocaleLowerCase() === key,
      );
      if (existing) {
        existing.source = [...new Set([...existing.source.split('; '), source])].join('; ');
        if (kind === 'reported') existing.kind = 'reported';
        return;
      }
      deterministicEvidence.push({
        source,
        text: normalizedText,
        kind: source.startsWith('Document-described indicator') ? 'reported' : kind,
      });
    }
  };
  const normalizedEvidence = result.cross_verification?.normalized_evidence;
  if (Array.isArray(normalizedEvidence) && normalizedEvidence.length > 0) {
    for (const item of normalizedEvidence) {
      const provenance = item.provenance?.length
        ? item.provenance
        : [{ source: item.source, extraction_method: item.extraction_method }];
      const sources = [...new Set(provenance.map((entry) =>
        `${entry.source} via ${entry.extraction_method}`,
      ))].join('; ');
      const reportedInDocument = item.observation_scope === 'reported_in_document_text'
        || item.observation_scopes?.includes('reported_in_document_text');
      addDeterministic(
        reportedInDocument
          ? `Document-described indicator (${sources}; not independently observed)`
          : `${item.kind.replace(/_/g, ' ')} (${sources})`,
        [item.matched_evidence, item.explanation].filter(Boolean).join(' — '),
      );
    }
  } else {
    for (const item of result.evidence?.url_analysis ?? []) {
      for (const indicator of item.risk_indicators ?? []) {
        addDeterministic(`Static URL check${item.domain ? ` (${item.domain})` : ''}`, indicator);
      }
    }

    const fileSecurity = result.file_analysis?.security_analysis as
      | { suspicious_indicators?: unknown }
      | null
      | undefined;
    const staticFileIndicators = Array.isArray(fileSecurity?.suspicious_indicators)
      ? formatStaticIndicatorList(fileSecurity.suspicious_indicators)
      : [];
    for (const indicator of staticFileIndicators) {
      addDeterministic('Static file inspection', indicator);
    }

    for (const finding of result.cross_verification?.findings ?? []) {
      addDeterministic('Cross-evidence verification', finding);
    }
    for (const match of result.cross_verification?.cross_evidence_matches ?? []) {
      addDeterministic('Cross-evidence match', match);
    }

    const credentialEvidence = result.cross_verification?.credential_request_evidence;
    if (credentialEvidence?.credential_request_detected) {
      const types = credentialEvidence.credential_request_types?.join(', ');
      addDeterministic(
        'Credential request check',
        `Credential request detected${types ? `: ${types}` : ''}${credentialEvidence.urgency_indicators ? '; urgency language detected' : ''}.`,
      );
    }
  }
  return {
    ...llm,
    ...confidenceFields,
    analysis_id: result.analysis_id ?? llm.analysis_id,
    report_id: result.report_id !== undefined ? result.report_id : llm.report_id,
    analyzed_at: result.analyzed_at ?? llm.analyzed_at,
    threat_assessment: result.threat_assessment ?? llm.threat_assessment,

    analysis_status:
      llm.analysis_status === 'failed'
        ? 'failed'
        : llm.analysis_status === 'incomplete'
          ? 'incomplete'
          : 'complete',

    processing_status: result.analysis_status,
    deterministic_analysis_status: result.deterministic_analysis_status,
    model_verification_status: result.model_verification_status ?? llm.model_verification_status,
    refresh_attempt: result.refresh_attempt,
    processing_stages: result.processing_stages,
    processing_errors: result.processing_errors,
    processing_warnings: result.processing_warnings,
    analysis_limitations: result.analysis_limitations,
    technical_error: result.technical_error ?? llm.technical_error,
    deterministic_findings: result.deterministic_findings,
    report_metadata: result.report_metadata,

    evidence:
      llm.evidence || [],

    evidence_items: deterministicEvidence,

    source_evidence: result.evidence as unknown as Record<string, unknown>,

    detected_urls:
      result.evidence
        ?.detected_urls || [],

    url_analysis:
      result.evidence
        ?.url_analysis || [],

    cross_verification:
      result.cross_verification,

    consistency_check:
      result.consistency_check,

    file_analysis:
      result.file_analysis,

    credential_request_evidence:
      result.cross_verification
        ?.credential_request_evidence,
  };
}

/*
 * ============================================================
 * BACKEND MESSAGE → FRONTEND MESSAGE
 * ============================================================
 */

function mapBackendMessage(
  message: BackendMessage
): Message {
  const hasAttachment =
    Boolean(
      message.attachment_path
    );

  const attachmentFileName =
    message.attachment_path
      ? message.attachment_path.split(
          /[\\/]/
        ).pop()
      : undefined;

  return {
    message_id:
      Number(
        message.message_id
      ),

    message_number:
      message.message_number,

    chat_id:
      Number(
        message.chat_id
      ),

    sender_id:
      Number(
        message.sender_id
      ),

    sender_username:
      message.sender_username ||
      undefined,

    message_text:
      message.message_text,

    content:
      message.message_text,

    receiver_id:
      undefined,

    message_type:
      hasAttachment
        ? 'file'
        : 'text',

    attachment:
      hasAttachment
        ? {
            file_name:
              message.attachment_name ||
              attachmentFileName ||
              'attachment',

            file_type:
              message.attachment_type ||
              'application/octet-stream',

            file_url:
              message.attachment_path ||
              undefined,

            attachment_path:
              message.attachment_path ||
              undefined,
          }
        : undefined,

    attachment_type:
      message.attachment_type ||
      undefined,

    attachment_path:
      message.attachment_path ||
      undefined,

    url:
      message.url ||
      undefined,

    sent_at:
      message.sent_at,

    timestamp:
      message.sent_at,

    sender_status:
      message.sender_status,

    created_at:
      message.sent_at,

    analysis:
      mapAIAnalysis(message.ai_analysis),
  };
}

/*
 * ============================================================
 * CHAT SERVICE
 * ============================================================
 */

export const chatService = {

  /*
   * ==========================================================
   * CREATE CHAT
   * ==========================================================
   */

  async createChat(
    userId: number,
    recipientId: number
  ): Promise<Chat> {

    if (
      !Number.isInteger(
        userId
      ) ||
      userId <= 0
    ) {
      throw new Error(
        'Invalid current user ID.'
      );
    }

    if (
      !Number.isInteger(
        recipientId
      ) ||
      recipientId <= 0
    ) {
      throw new Error(
        'Invalid recipient ID.'
      );
    }

    const response =
      await apiRequest<{
        message: string;
        chat_id: number;
      }>(
        '/chats/create',
        {
          method: 'POST',

          body: JSON.stringify({
            user1_id:
              userId,

            user2_id:
              recipientId,
          }),
        }
      );

    const chatId =
      Number(
        response.chat_id
      );

    if (
      !Number.isInteger(
        chatId
      ) ||
      chatId <= 0
    ) {
      throw new Error(
        'Backend returned an invalid chat ID.'
      );
    }

    return {
      chat_id:
        chatId,

      participant_id:
        recipientId,
    };
  },

  invalidateConversations: invalidateConversationReads,

  getCachedChats(): Chat[] | null {
    return conversationCache?.token === localStorage.getItem('securechat_token') ? conversationCache.chats : null;
  },

  getCachedMessagePage(chatId: number): MessagePage | null {
    const cached = messagePageCache.get(chatId);
    return cached?.token === localStorage.getItem('securechat_token') ? cached.page : null;
  },

  async getChats(options: { signal?: AbortSignal; force?: boolean } = {}): Promise<Chat[]> {
    if (options.signal?.aborted) throw new DOMException('Request cancelled.', 'AbortError');
    const token = localStorage.getItem('securechat_token') ?? '';
    if (!options.force && conversationCache?.token === token && conversationCache.revision === conversationRevision
      && conversationCache.expiresAt > Date.now()) return conversationCache.chats;
    const revision = conversationRevision;
    const key = JSON.stringify([token, revision]);
    let request = conversationReads.get(key);
    if (!request) {
      request = (async () => {
    const response = await apiRequest<{
      chats: Array<{
        chat_id: number;
        participant_id: number;
        participant_name?: string | null;
        participant_username?: string | null;
        participant_active?: boolean;
        classification?: 'saved_contact' | 'unknown_sender';
        last_message?: string | null;
        last_message_time?: string | null;
        latest_incoming?: Chat['latest_incoming'];
        unread_count?: number;
      }>;
    }>('/chats', { method: 'GET', cache: 'no-store' });

    if (!response || !Array.isArray(response.chats)) {
      throw new Error('Backend returned an invalid conversation list.');
    }

    return response.chats.map((chat) => {
      const chatId = Number(chat.chat_id);
      const participantId = Number(chat.participant_id);
      if (
        !Number.isInteger(chatId) || chatId <= 0 ||
        !Number.isInteger(participantId) || participantId <= 0
      ) {
        throw new Error('Backend returned invalid conversation metadata.');
      }

      return {
        chat_id: chatId,
        participant_id: participantId,
        participant_name: chat.participant_name || undefined,
        participant_username: chat.participant_username || undefined,
        participant_active: chat.participant_active,
        classification: chat.classification,
        last_message: chat.last_message || '',
        last_message_time: chat.last_message_time || undefined,
        latest_incoming: chat.latest_incoming ?? null,
        unread_count: Number(chat.unread_count ?? 0),
      };
    });
      })();
      conversationReads.set(key, request);
      const pending = request;
      void pending.finally(() => {
        if (conversationReads.get(key) === pending) conversationReads.delete(key);
      }).catch(() => { /* Each consumer handles its request failure. */ });
    }
    const chats = await withRequestSignal(request, options.signal);
    if (revision === conversationRevision && token === localStorage.getItem('securechat_token')) {
      conversationCache = { token, revision, chats, expiresAt: Date.now() + 30_000 };
    }
    return chats;
  },

  /*
   * ==========================================================
   * GET REAL CHAT METADATA
   * ==========================================================
   */

  async getChat(
    chatId: number,
    userId: number,
    options: { signal?: AbortSignal } = {},
  ): Promise<Chat> {
    if (!Number.isInteger(chatId) || chatId <= 0) {
      throw new Error('Invalid chat ID.');
    }

    if (!Number.isInteger(userId) || userId <= 0) {
      throw new Error('Invalid current user ID.');
    }

    const params = new URLSearchParams({
      user_id: String(userId),
    });

    const endpoint =
      '/chats/' + chatId + '?' + params.toString();

    const response = await apiRequest<{
      chat_id: number;
      participant_id: number;
      participant_name?: string | null;
      participant_username?: string | null;
      participant_active?: boolean;
      classification?: 'saved_contact' | 'unknown_sender';
    }>(endpoint, {
      method: 'GET',
      signal: options.signal,
      cache: 'no-store',
      timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
    });

    const responseChatId = Number(response.chat_id);
    const participantId = Number(response.participant_id);

    if (
      !Number.isInteger(responseChatId) ||
      responseChatId !== chatId ||
      !Number.isInteger(participantId) ||
      participantId <= 0
    ) {
      throw new Error('Backend returned invalid chat metadata.');
    }

    return {
      chat_id: responseChatId,
      participant_id: participantId,
      participant_name: response.participant_name || undefined,
      participant_username: response.participant_username || undefined,
      participant_active: response.participant_active,
      classification: response.classification,
    };
  },

  async markChatRead(
    chatId: number,
    throughMessageId?: number,
  ): Promise<void> {
    if (!Number.isInteger(chatId) || chatId <= 0) {
      throw new Error('Invalid chat ID.');
    }

    if (
      throughMessageId !== undefined &&
      (!Number.isInteger(throughMessageId) || throughMessageId < 0)
    ) {
      throw new Error('Invalid read watermark.');
    }

    const key = JSON.stringify([localStorage.getItem('securechat_token'), chatId]);
    if (throughMessageId !== undefined && (readWatermarks.get(key) ?? -1) >= throughMessageId) return;
    const pending = readRequests.get(key);
    if (throughMessageId !== undefined && pending && pending.through >= throughMessageId) return pending.request;
    const request = apiRequest(`/chats/${chatId}/read`, {
      method: 'POST',
      body: throughMessageId === undefined
        ? undefined
        : JSON.stringify({ through_message_id: throughMessageId }),
    }).then(() => {
      if (throughMessageId !== undefined) readWatermarks.set(key, Math.max(readWatermarks.get(key) ?? 0, throughMessageId));
      invalidateConversationReads(chatId, false);
    });
    readRequests.set(key, { through: throughMessageId ?? Number.MAX_SAFE_INTEGER, request });
    try { await request; }
    finally { if (readRequests.get(key)?.request === request) readRequests.delete(key); }
  },

  async clearChat(chatId: number): Promise<void> {
    await apiRequest(`/chats/${chatId}/messages`, { method: 'DELETE' });
    invalidateConversationReads(chatId);
  },

  async deleteChat(chatId: number): Promise<void> {
    await apiRequest(`/chats/${chatId}`, { method: 'DELETE' });
    invalidateConversationReads(chatId);
  },

  /*
   * ==========================================================
   * GET MESSAGES
   * ==========================================================
   */

  async getMessages(chatId: number, options: GetMessagesOptions = {}): Promise<Message[]> {
    return (await chatService.getMessagePage(chatId, options)).messages;
  },

  async getMessagePage(chatId: number, options: GetMessagesOptions = {}): Promise<MessagePage> {
    if (!Number.isSafeInteger(chatId) || chatId <= 0) throw new Error('Invalid chat ID.');
    if (options.signal?.aborted) throw new DOMException('Request cancelled.', 'AbortError');
    const token = localStorage.getItem('securechat_token') ?? '';
    const recent = options.beforeMessageId === undefined && options.afterMessageId === undefined && !options.search && (options.limit ?? 50) === 50;
    const cached = messagePageCache.get(chatId);
    if (recent && !options.force && cached?.token === token && cached.expiresAt > Date.now()) return cached.page;
    const params = new URLSearchParams({ analyze: 'false', limit: String(options.limit ?? 50) });
    if (options.beforeMessageId !== undefined) params.set('before_message_id', String(options.beforeMessageId));
    if (options.afterMessageId !== undefined) params.set('after_message_id', String(options.afterMessageId));
    if (options.search) params.set('search', options.search);
    const revision = conversationRevision;
    const key = JSON.stringify([token, chatId, params.toString(), revision]);
    let request = messagePageReads.get(key);
    if (!request) {
      request = (async () => {
        const response = await apiRequest<{ chat_id: number; messages: BackendMessage[]; has_more?: boolean;
          next_before_message_id?: number | null; latest_message_id?: number; cleared_before_message_id?: number }>(`/messages/${chatId}?${params}`, {
          method: 'GET', timeoutMs: options.timeoutMs ?? 8_000, cache: 'no-store',
        });
        if (!response || Number(response.chat_id) !== chatId || !Array.isArray(response.messages)
          || response.messages.some((message) => Number(message.chat_id) !== chatId
            || !Number.isSafeInteger(Number(message.message_id)) || Number(message.message_id) <= 0)) {
          throw new Error('Backend returned an invalid conversation snapshot.');
        }
        const messages = response.messages.map(mapBackendMessage);
        const page: MessagePage = { messages, hasMore: response.has_more === true,
          nextBeforeMessageId: response.next_before_message_id ?? messages[0]?.message_id ?? null,
          latestMessageId: response.latest_message_id ?? messages.reduce((id, message) => Math.max(id, message.message_id), 0),
          clearedBeforeMessageId: response.cleared_before_message_id ?? 0 };
        if (recent && revision === conversationRevision && token === localStorage.getItem('securechat_token')) {
          if (messagePageCache.size >= 50) messagePageCache.delete(messagePageCache.keys().next().value!);
          messagePageCache.set(chatId, { token, page, expiresAt: Date.now() + 30_000 });
        }
        return page;
      })();
      messagePageReads.set(key, request);
      const pending = request;
      void pending.finally(() => {
        if (messagePageReads.get(key) === pending) messagePageReads.delete(key);
      }).catch(() => {});
    }
    return withRequestSignal(request, options.signal);
  },

  async getAnalysisJobs(
    chatId: number,
    options: { signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<AnalysisProgressSnapshot> {
    if (!Number.isInteger(chatId) || chatId <= 0) {
      throw new Error('Invalid chat ID.');
    }
    const snapshot = await apiRequest<AnalysisProgressSnapshot>(
      `/chats/${chatId}/analysis-jobs?limit=200`,
      {
        method: 'GET',
        signal: options.signal,
        timeoutMs: options.timeoutMs ?? ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
        cache: 'no-store',
      },
    );
    if (!snapshot || snapshot.chat_id !== chatId || !Array.isArray(snapshot.jobs)) {
      throw new Error('Backend returned invalid analysis job status.');
    }
    return snapshot;
  },

  async refreshAnalysis(
    messageId: number,
    options: GetMessagesOptions = {},
  ): Promise<Message> {
    if (!Number.isInteger(messageId) || messageId <= 0) {
      throw new Error('Invalid message ID.');
    }
    if (options.signal?.aborted) throw new DOMException('The request was aborted.', 'AbortError');

    const timeoutMs = options.timeoutMs ?? await analysisRequestTimeout(options.signal);

    const requestId = createRequestId();
    const progressController = new AbortController();
    const abortProgress = () => progressController.abort();
    options.signal?.addEventListener('abort', abortProgress, { once: true });
    let latestProgress: AnalysisProgressSnapshot | undefined;
    const progressTask = options.onProgress
      ? pollAnalysisProgress(requestId, progressController.signal, (snapshot) => {
          latestProgress = snapshot;
          if (!options.signal?.aborted) options.onProgress?.(snapshot);
        })
      : undefined;

    try {
      const response = await apiRequest<BackendMessage>(
        `/messages/${messageId}/analysis/refresh`,
        {
          method: 'POST',
          signal: options.signal,
          timeoutMs,
          headers: { 'X-Analysis-Request-ID': requestId },
        },
      );

      if (!response || Number(response.message_id) !== messageId || !response.ai_analysis) {
        throw new Error('Backend returned an invalid refreshed analysis result.');
      }

      // Drain the live poll before the final read so an older in-flight stage
      // cannot replace the terminal snapshot after the response is available.
      progressController.abort();
      await progressTask;

      if (options.onProgress && !options.signal?.aborted &&
        (!latestProgress || latestProgress.status === 'running')) {
        try {
          const finalSnapshot = await apiRequest<AnalysisProgressSnapshot>(
            `/analysis-progress/${requestId}`,
            { method: 'GET', signal: options.signal, cache: 'no-store', timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS },
          );
          options.onProgress(finalSnapshot);
        } catch {
          // The refreshed message result remains authoritative if progress expires.
        }
      }

      return mapBackendMessage(response);
    } finally {
      progressController.abort();
      options.signal?.removeEventListener('abort', abortProgress);
      await progressTask;
    }
  },

  /*
   * ==========================================================
   * SEND TEXT MESSAGE
   * ==========================================================
   */

  async sendMessage(
    chatId: number,
    senderId: number,
    receiverId: number,
    content: string,
    clientMessageId: string,
  ): Promise<Message> {

    if (
      !Number.isInteger(
        chatId
      ) ||
      chatId <= 0
    ) {
      throw new Error(
        'Invalid chat ID.'
      );
    }

    if (
      !Number.isInteger(
        senderId
      ) ||
      senderId <= 0
    ) {
      throw new Error(
        'Invalid sender ID.'
      );
    }

    if (
      !Number.isInteger(
        receiverId
      ) ||
      receiverId <= 0
    ) {
      throw new Error(
        'Invalid recipient ID.'
      );
    }

    const cleanContent =
      content.trim();

    if (!cleanContent) {
      throw new Error(
        'Message cannot be empty.'
      );
    }

    const response =
      await apiRequest<
        SendMessageBackendResponse
      >(
        '/messages/send',
        {
          method: 'POST',

          body: JSON.stringify({
            chat_id:
              chatId,

            sender_id:
              senderId,

            recipient_id:
              receiverId,

            message_text:
              cleanContent,

            client_message_id:
              clientMessageId,
          }),
        }
      );

    invalidateConversationReads(chatId);
    return {
      message_id:
        Number(
          response.message_id
        ),

      chat_id:
        chatId,

      sender_id:
        senderId,

      receiver_id:
        receiverId,

      message_text:
        cleanContent,

      content:
        cleanContent,

      timestamp:
        response.sent_at,

      sent_at:
        response.sent_at,
    };
  },

  /*
   * ==========================================================
   * SEND ATTACHMENT
   * ==========================================================
   */

  async sendAttachment(
    chatId: number,
    senderId: number,
    receiverId: number,
    file: File,
    clientMessageId: string,
    content = ''
  ): Promise<Message> {

    if (
      !Number.isInteger(
        chatId
      ) ||
      chatId <= 0
    ) {
      throw new Error(
        'Invalid chat ID.'
      );
    }

    if (
      !Number.isInteger(
        senderId
      ) ||
      senderId <= 0
    ) {
      throw new Error(
        'Invalid sender ID.'
      );
    }

    if (
      !Number.isInteger(
        receiverId
      ) ||
      receiverId <= 0
    ) {
      throw new Error(
        'Invalid recipient ID.'
      );
    }

    const formData =
      new FormData();

    formData.append(
      'chat_id',
      String(chatId)
    );

    formData.append(
      'sender_id',
      String(senderId)
    );

    formData.append(
      'recipient_id',
      String(receiverId)
    );

    formData.append(
      'message_text',
      content
    );

    formData.append(
      'client_message_id',
      clientMessageId
    );

    formData.append(
      'file',
      file
    );

    const response =
      await apiRequest<
        SendAttachmentBackendResponse
      >(
        '/messages/send-attachment',
        {
          method: 'POST',
          body: formData,
        }
      );

    invalidateConversationReads(chatId);
    return {
      message_id:
        Number(
          response.message_id
        ),

      chat_id:
        chatId,

      sender_id:
        senderId,

      receiver_id:
        receiverId,

      message_text:
        content,

      content:
        content,

      message_type:
        'file',

      attachment_type:
        response.attachment_type,

      attachment: {
        file_name:
          file.name,

        file_type:
          response.attachment_type ||
          file.type ||
          'application/octet-stream',

        file_size:
          file.size,

        file_url:
          response.attachment_url || response.attachment_path,

        attachment_path:
          response.attachment_url || response.attachment_path,
      },

      timestamp:
        response.sent_at,

      sent_at:
        response.sent_at,
    };
  },
};
