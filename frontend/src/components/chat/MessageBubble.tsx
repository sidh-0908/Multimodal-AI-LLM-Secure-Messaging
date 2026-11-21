import {
  useState,
  useCallback,
  useEffect,
  useRef,
} from 'react';

import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  FileText,
  Image as ImageIcon,
} from 'lucide-react';

import type {
  AnalysisProgressJob,
  Message,
} from '@/types';
import SecurityResultCard from './SecurityResultCard';
import AISecurityLoading from './AISecurityLoading';
import AnalysisJobStatusNotice from './AnalysisJobStatusNotice';

import {
  formatTime,
  formatFileSize,
} from '@/utils/format';
import { getResultState } from '@/utils/analysisResult';
import { isArchiveInspectionIncomplete } from '@/utils/analysisDisplay';

import Modal from '@/components/ui/Modal';
import Button from '@/components/ui/Button';
import WarningIcon from '@/components/ui/WarningIcon';
import { apiBlob } from '@/services/api';

const URL_REGEX =
  /(https?:\/\/[^\s]+)/i;

interface MessageBubbleProps {
  message: Message;
  isOwn: boolean;
  isUnknownSender: boolean;
  onShowAnalysisDetails: (analysis: Message['analysis']) => void;
  analysisJob?: AnalysisProgressJob;
  onRetryAnalysis?: () => void;
  retryingAnalysis?: boolean;
}

export default function MessageBubble({
  message,
  isOwn,
  isUnknownSender,
  onShowAnalysisDetails,
  analysisJob: receivedAnalysisJob,
  onRetryAnalysis,
  retryingAnalysis = false,
}: MessageBubbleProps) {
  // Progress belongs to one received message and must never leak into another
  // message's card, an outgoing message, or a saved-contact conversation.
  const analysisJob = isUnknownSender && !isOwn && !message.is_own &&
    message.sender_status === 'unknown_sender' &&
    receivedAnalysisJob?.message_id === message.message_id
    ? receivedAnalysisJob
    : undefined;
  const [linkToOpen, setLinkToOpen] =
    useState<string | null>(null);

  const attachmentPath =
    message.attachment?.attachment_path ||
    message.attachment?.file_url ||
    message.attachment_path ||
    '';
  const isImage = message.attachment?.file_type?.startsWith('image/') ?? false;
  const attachmentPreviewRef = useRef<HTMLDivElement>(null);
  const downloadInProgressRef = useRef(false);
  const downloadControllerRef = useRef<AbortController | null>(null);
  const [previewRequestedPath, setPreviewRequestedPath] = useState<string | null>(null);
  const [downloadState, setDownloadState] = useState<'idle' | 'loading' | 'failed'>('idle');

  const [secureAttachmentUrl, setSecureAttachmentUrl] =
    useState<string | null>(null);
  const [attachmentLoadState, setAttachmentLoadState] =
    useState<'idle' | 'loading' | 'ready' | 'failed'>('idle');
  const [attachmentLoadAttempt, setAttachmentLoadAttempt] =
    useState(0);

  useEffect(() => {
    if (!attachmentPath || !isImage) {
      return;
    }

    const preview = attachmentPreviewRef.current;
    if (!preview || typeof IntersectionObserver === 'undefined') {
      setPreviewRequestedPath(attachmentPath);
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setPreviewRequestedPath(attachmentPath);
          observer.disconnect();
        }
      },
      { rootMargin: '160px' },
    );
    observer.observe(preview);
    return () => observer.disconnect();
  }, [attachmentPath, isImage]);

  useEffect(() => {
    if (!attachmentPath) {
      setSecureAttachmentUrl(null);
      setAttachmentLoadState('failed');
      return;
    }

    if (!isImage) {
      setSecureAttachmentUrl(null);
      setAttachmentLoadState('idle');
      return;
    }

    if (previewRequestedPath !== attachmentPath) {
      setSecureAttachmentUrl(null);
      setAttachmentLoadState('idle');
      return;
    }

    const filename = attachmentPath.split(/[\\/]/).pop();
    if (!filename) {
      setSecureAttachmentUrl(null);
      setAttachmentLoadState('failed');
      return;
    }

    let cancelled = false;
    let objectUrl: string | undefined;
    const controller = new AbortController();
    setSecureAttachmentUrl(null);
    setAttachmentLoadState('loading');

    void apiBlob(`/attachments/${encodeURIComponent(filename)}`, {
      signal: controller.signal,
      timeoutMs: 60_000,
    })
      .then((blob) => {
        if (cancelled) {
          return;
        }
        objectUrl = URL.createObjectURL(blob);
        setSecureAttachmentUrl(objectUrl);
        setAttachmentLoadState('ready');
      })
      .catch(() => {
        if (!cancelled && !controller.signal.aborted) {
          setSecureAttachmentUrl(null);
          setAttachmentLoadState('failed');
        }
      });

    return () => {
      cancelled = true;
      controller.abort();
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [attachmentPath, attachmentLoadAttempt, isImage, previewRequestedPath]);

  useEffect(() => {
    setDownloadState('idle');
    downloadInProgressRef.current = false;
    return () => downloadControllerRef.current?.abort();
  }, [attachmentPath]);

  const handleAttachmentDownload = useCallback(async () => {
    if (!attachmentPath || !message.attachment || downloadInProgressRef.current) {
      return;
    }

    const filename = attachmentPath.split(/[\\/]/).pop();
    if (!filename) {
      setDownloadState('failed');
      return;
    }

    const controller = new AbortController();
    downloadControllerRef.current = controller;
    downloadInProgressRef.current = true;
    setDownloadState('loading');
    let objectUrl: string | undefined;

    try {
      const blob = await apiBlob(`/attachments/${encodeURIComponent(filename)}`, {
        signal: controller.signal,
        timeoutMs: 60_000,
      });
      if (controller.signal.aborted) {
        return;
      }

      objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = message.attachment.file_name || filename;
      link.rel = 'noopener';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setDownloadState('idle');
    } catch {
      if (!controller.signal.aborted) {
        setDownloadState('failed');
      }
    } finally {
      if (objectUrl) {
        window.setTimeout(() => URL.revokeObjectURL(objectUrl as string), 1000);
      }
      if (downloadControllerRef.current === controller) {
        downloadControllerRef.current = null;
        downloadInProgressRef.current = false;
      }
    }
  }, [attachmentPath, message.attachment]);

  const file = message.analysis?.file_analysis;
  const fileSecurity = file?.security_analysis as Record<string, unknown> | undefined;
  const fileLimited = /partial|unsupported|unknown|failed|timeout|incomplete|warning/i.test(
    String(file?.analysis_status ?? '') + ' ' + String(fileSecurity?.status ?? ''),
  ) || isArchiveInspectionIncomplete(file);
  const resultState = message.analysis
    ? getResultState(message.analysis, analysisJob, fileLimited, retryingAnalysis)
    : null;

  const isUrlSuspicious = (url: string) => {
    const normalizedUrl = url.trim().toLowerCase();
    const urlAnalysis = message.analysis?.url_analysis?.find(
      (candidate) => candidate.url.trim().toLowerCase() === normalizedUrl
    );

    return Boolean(
      urlAnalysis && (
        urlAnalysis.domain_is_ip ||
        urlAnalysis.uses_https === false ||
        (urlAnalysis.suspicious_path_terms?.length ?? 0) > 0 ||
        (urlAnalysis.risk_indicators?.length ?? 0) > 0
      )
    );
  };

  const handleLinkClick =
    useCallback(
      (
        url: string,
        suspicious: boolean
      ) => {
        if (suspicious) {
          setLinkToOpen(url);
        } else {
          window.open(
            url,
            '_blank',
            'noopener,noreferrer'
          );
        }
      },
      []
    );

  const confirmOpenLink = () => {
    if (!linkToOpen) {
      return;
    }

    window.open(
      linkToOpen,
      '_blank',
      'noopener,noreferrer'
    );

    setLinkToOpen(null);
  };

  const renderContent = () => {
    const content =
      message.content ??
      message.message_text ??
      '';

    if (!content) {
      return null;
    }

    const parts =
      content.split(
        /(https?:\/\/[^\s]+)/gi
      );

    return parts.map(
      (part, index) => {
        const isUrl =
          URL_REGEX.test(part);

        if (!isUrl) {
          return (
            <span key={index}>
              {part}
            </span>
          );
        }

        const suspicious = isUrlSuspicious(part);

        return (
          <button
            type="button"
            key={index}
            className={`inline max-w-full appearance-none border-0 bg-transparent p-0 align-baseline font-[inherit] break-all text-left underline [overflow-wrap:anywhere] ${
              suspicious
                ? 'text-amber-400 decoration-amber-400'
                : 'text-blue-400 decoration-blue-400'
            } hover:opacity-80 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300`}
            onClick={(event) => {
              event.stopPropagation();

              handleLinkClick(part, suspicious);
            }}
            title={suspicious ? 'Suspicious link detected' : 'Open link'}
            aria-label={`${suspicious ? 'Open suspicious link' : 'Open link'}: ${part}`}
          >
            {part}

            {suspicious && (
              <WarningIcon variant="triangle" className="ml-1 inline h-3 w-3" />
            )}
          </button>
        );
      }
    );
  };

  const renderDownloadButton = () => (
    <button type="button" onClick={() => void handleAttachmentDownload()}
      disabled={!attachmentPath || downloadState === 'loading'}
      className={`message-attachment-download inline-flex min-h-9 shrink-0 items-center justify-center rounded-md border px-2.5 text-xs font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300 disabled:cursor-wait disabled:opacity-60 ${
        downloadState === 'failed' ? 'border-amber-400/25 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20'
          : 'border-teal-400/25 bg-teal-500/10 text-teal-200 hover:bg-teal-500/20'
      }`}
      aria-label={`${downloadState === 'failed' ? 'Retry download' : 'Download'} ${message.attachment?.file_name ?? 'attachment'}`}
      aria-busy={downloadState === 'loading'}>
      {downloadState === 'loading' ? 'Downloading…' : downloadState === 'failed' ? 'Retry' : 'Download'}
    </button>
  );

  const renderAttachment = () => {
    if (!message.attachment) {
      return null;
    }

    if (isImage) {
      return (
        <div ref={attachmentPreviewRef} className="message-attachment message-attachment-image mb-2 w-full max-w-[340px] overflow-hidden rounded-lg">
          {secureAttachmentUrl ? (
            <img
              src={secureAttachmentUrl}
              alt={
                message.attachment
                  .file_name
              }
              className="h-auto max-h-80 w-full object-contain"
              onError={() => { setSecureAttachmentUrl(null); setAttachmentLoadState('failed'); }}
            />
          ) : (
            <div className="flex items-center justify-center gap-2 bg-slate-700/50 px-4 py-8">
              <ImageIcon className="w-8 h-8 text-slate-500" />

              <span className="min-w-0 break-words text-xs text-slate-400 [overflow-wrap:anywhere]">
                {
                  message.attachment
                    .file_name
                }
              </span>
              {attachmentLoadState === 'failed' && attachmentPath && (
                <button
                  type="button"
                  onClick={() => setAttachmentLoadAttempt((attempt) => attempt + 1)}
                  className="shrink-0 rounded-md border border-slate-600 px-2 py-1 text-xs text-teal-200 hover:bg-slate-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-teal-300"
                >
                  Retry preview
                </button>
              )}
              {attachmentLoadState === 'idle' && (
                <span className="shrink-0 text-[10px] text-slate-500" role="status">
                  Preview loads when visible
                </span>
              )}
              {attachmentLoadState === 'loading' && (
                <span className="shrink-0 text-[10px] text-slate-400" role="status">
                  Loading preview…
                </span>
              )}
            </div>
          )}
          <div className="flex min-w-0 items-center gap-2 px-2 py-2">
            <span className="min-w-0 flex-1 truncate text-xs" title={message.attachment.file_name}>{message.attachment.file_name}</span>
            {renderDownloadButton()}
          </div>
        </div>
      );
    }

    return (
      <div className="message-attachment mb-2 grid w-full max-w-[340px] min-w-0 grid-cols-[2.5rem_minmax(0,1fr)_auto] items-center gap-2 rounded-lg bg-slate-700/40 p-2.5">

        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-slate-600/50">
          <FileText className="w-5 h-5 text-slate-300" />
        </div>

        <div className="min-w-0">

          <p
            className="truncate text-xs font-medium text-slate-200"
            title={message.attachment.file_name}
          >
            {
              message.attachment
                .file_name
            }
          </p>

          <p
            className="mt-1 break-all text-[10px] leading-4 text-slate-400 [overflow-wrap:anywhere]"
            title={message.attachment.file_type || 'File type unavailable'}
          >
            {message.attachment.file_type || 'File type unavailable'}
          </p>
          {message.attachment.file_size && (
            <p className="mt-0.5 text-[10px] leading-4 text-slate-500">
              {formatFileSize(message.attachment.file_size)}
            </p>
          )}
        </div>

        {renderDownloadButton()}
      </div>
    );
  };

  return (
    <>
      <div
        className={"message-row flex flex-col " + (isOwn ? "items-end" : "items-start") + " mb-2 animate-slideInRight" + (analysisJob?.status === 'running' ? ' has-running-analysis' : '')}
      >
        <div
          className={`min-w-0 max-w-[85%] sm:max-w-[75%] ${
            isOwn
              ? 'items-end'
              : 'items-start'
          } flex flex-col`}
        >

          {isUnknownSender &&
            !isOwn && (
              <div className="flex items-center gap-1.5 mb-1 px-1">
                <Shield className="w-3 h-3 text-amber-400" />

                <span className="text-[10px] font-medium text-amber-400">
                  Unknown Sender
                </span>

              </div>
            )}

          <div
            className={`message-bubble ${isOwn ? 'is-own' : 'is-incoming'} rounded-2xl px-3.5 py-2.5 ${
              isOwn
                ? 'bg-teal-600/90 text-white rounded-br-md'
                : isUnknownSender
                ? 'bg-slate-800/80 text-slate-100 border border-amber-500/20 rounded-bl-md'
                : 'bg-slate-800/80 text-slate-100 rounded-bl-md'
            }`}
          >
            {renderAttachment()}

            {(
              message.content ??
              message.message_text
            ) && (
              <div className="min-w-0 whitespace-pre-wrap break-words text-sm leading-relaxed [overflow-wrap:anywhere]">
                {renderContent()}
              </div>
            )}

            <div
              className={`mt-2 flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1 ${
                isOwn
                  ? 'justify-end'
                  : 'justify-start'
              }`}
            >
              <span
                className={`shrink-0 text-[10px] ${
                  isOwn
                    ? 'text-teal-200/70'
                    : 'text-slate-500'
                }`}
              >
                {formatTime(
                  message.timestamp ||
                    message.sent_at ||
                    message.created_at
                )}
              </span>

              {resultState && (
                <span
                  className={`inline-flex min-w-0 items-center gap-0.5 text-[10px] ${
                    resultState.active ? 'text-cyan-300' : resultState.confirmedThreat ? 'text-red-400'
                      : resultState.safe ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {resultState.confirmedThreat ? (
                    <ShieldAlert className="w-2.5 h-2.5" />
                  ) : resultState.safe ? (
                    <ShieldCheck className="w-2.5 h-2.5" />
                  ) : !resultState.active && !(isUnknownSender && !isOwn) && <WarningIcon variant="triangle" className="w-2.5 h-2.5" />}

                  {resultState.active ? 'Analysis In Progress' : resultState.confirmedThreat ? 'Threat Detected'
                    : resultState.safe ? 'No Threat Detected' : resultState.failed ? 'Analysis Incomplete'
                    : resultState.unsupported ? 'Unsupported File' : resultState.partial ? 'Partial Analysis' : 'Unable to Determine'}
                </span>
              )}
            </div>
          </div>

        </div>
        {isUnknownSender && !isOwn && (message.analysis || analysisJob || retryingAnalysis) && (
          analysisJob?.status === 'running' ? (
            <div className="chat-analysis-loading-slot">
              <AISecurityLoading
                progress={null}
                job={analysisJob}
                messageNumber={message.message_number ?? message.message_id}
              />
            </div>
          ) : analysisJob?.status === 'queued' ? (
            <div className="my-2 box-border w-full min-w-0 self-start">
              <AnalysisJobStatusNotice job={analysisJob} />
            </div>
          ) : retryingAnalysis ? (
            <p role="status" className="my-2 text-xs text-slate-300">Requesting security analysis…</p>
          ) : (
          <section className="analysis-result-container my-2 box-border w-full min-w-0 max-w-[624px] self-start" aria-label={`Security analysis for message ${message.message_number ?? message.message_id}`}>
            <SecurityResultCard
              analysis={message.analysis}
              job={analysisJob}
              onShowDetails={message.analysis ? () => onShowAnalysisDetails(message.analysis) : undefined}
              onRetry={onRetryAnalysis}
              retrying={retryingAnalysis}
            />
          </section>
          )
        )}
      </div>

      {/* =====================================================
          SUSPICIOUS LINK MODAL
          ===================================================== */}

      <Modal
        open={!!linkToOpen}
        onClose={() =>
          setLinkToOpen(null)
        }
        title="Suspicious Link Detected"
        size="sm"
        footer={
          <div className="flex gap-2 justify-end">
            <Button
              variant="ghost"
              onClick={() =>
                setLinkToOpen(null)
              }
            >
              Cancel
            </Button>

            <Button
              variant="danger"
              onClick={
                confirmOpenLink
              }
            >
              Open Link Anyway
            </Button>
          </div>
        }
      >
        <div className="flex items-start gap-3">
          <WarningIcon variant="triangle" className="w-6 h-6 text-amber-400 shrink-0 mt-0.5" />

          <div>
            <p className="text-sm text-slate-300 mb-2">
              This link has been flagged as
              suspicious by the AI security
              analysis.
            </p>

            <p className="text-xs text-slate-500 font-mono break-all bg-slate-900/50 p-2 rounded border border-slate-700/30">
              {linkToOpen}
            </p>

            <p className="text-xs text-slate-400 mt-2">
              Are you sure you want to open
              this link? It may lead to a
              malicious website.
            </p>
          </div>
        </div>
      </Modal>
    </>
  );
}
