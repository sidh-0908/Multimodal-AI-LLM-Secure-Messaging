import {
  useState,
  useEffect,
  useLayoutEffect,
  useRef,
  useCallback,
  useMemo,
} from 'react';

import {
  useNavigate,
  useLocation,
  useParams,
} from 'react-router-dom';

import {
  ArrowLeft,
  ArrowDown,
  MessageCircle,
  RefreshCw,
  Eye,
  Search,
  ChevronUp,
  ChevronDown,
  X,
  Eraser,
  Trash2,
  UserPlus,
} from 'lucide-react';

import ChatList from '@/components/chat/ChatList';
import MessageBubble from '@/components/chat/MessageBubble';
import Composer from '@/components/chat/Composer';
import AnalysisDetailsModal from '@/components/chat/AnalysisDetailsModal';

import Avatar from '@/components/ui/Avatar';
import Modal from '@/components/ui/Modal';
import Button from '@/components/ui/Button';
import { ActionMenu, SectionHeader, WaveBackground } from '@/components/messaging/MessagingUI';
import { messageSearchIds, messagingTimestamp } from '@/utils/messagingView';
import '@/chat-workspace.css';

import {
  EmptyState,
  ErrorState,
} from '@/components/ui/SearchInput';

import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/context/ToastContext';
import { useChatUnread } from '@/context/ChatUnreadContext';

import {
  chatService,
  contactService,
} from '@/services';

import type {
  AnalysisProgressSnapshot,
  Chat,
  Message,
  AIAnalysis,
} from '@/types';
import { realtimeService } from '@/services/realtimeService';
import { mergeMessagePage } from '@/utils/messageTimeline';
import {
  canApplyMessageSnapshot,
  createMessageSyncWork,
  hasMessageSyncWork,
  restoreMessageSyncWork,
  takeMessageSyncWork,
  type MessageSyncWork,
} from '@/utils/messageSynchronization';
import { selectUnknownSenderChats } from '@/utils/chatSections';
import {
  analysisProgressFingerprint,
} from '@/services/analysisRefresh';

interface StartChatWindow {
  securechat_startChat?: (
    id: number,
    name?: string
  ) => void;
}

interface MessageProgressRequest {
  id: number;
  controller: AbortController;
  onProgress: (snapshot: AnalysisProgressSnapshot) => void;
}

const ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS = 8_000;

function createClientMessageId(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (character) => {
    const random = Math.floor(Math.random() * 16);
    return (character === 'x' ? random : (random & 0x3) | 0x8).toString(16);
  });
}

export default function Chats() {
  const { user } = useAuth();
  const { addToast } = useToast();
  const { refreshUnreadCounts } = useChatUnread();

  const navigate = useNavigate();
  const location = useLocation();

  const {
    chatId: routeChatId,
  } = useParams();

  const isUnknownSection = location.pathname.startsWith('/unknown');
  const isUnknownSectionRef = useRef(isUnknownSection);
  isUnknownSectionRef.current = isUnknownSection;

  const [chats, setChats] = useState<Chat[]>(() => chatService.getCachedChats() ?? []);
  const [activeChat, setActiveChat] =
    useState<Chat | null>(null);

  const [messages, setMessages] =
    useState<Message[]>([]);

  const [messagesLoadedForChatId, setMessagesLoadedForChatId] =
    useState<number | null>(null);

  const [loadingChats, setLoadingChats] =
    useState(true);

  const [chatListError, setChatListError] =
    useState('');

  const [chatsLoadedForUser, setChatsLoadedForUser] =
    useState<number | null>(null);

  const [loadingMessages, setLoadingMessages] =
    useState(false);

  const [messageError, setMessageError] =
    useState('');

  const [analysisProgress, setAnalysisProgress] =
    useState<AnalysisProgressSnapshot | null>(null);
  const [analysisProgressError, setAnalysisProgressError] =
    useState<{ chatId: number; message: string } | null>(null);

  const [showLatestMessagesButton, setShowLatestMessagesButton] =
    useState(false);

  const [uploading, setUploading] =
    useState(false);
  const [sending, setSending] = useState(false);
  const [uploadName, setUploadName] = useState('');
  const sendInProgress = useRef(false);
  const currentUserIdRef = useRef(user?.user_id);
  currentUserIdRef.current = user?.user_id;
  const [conversationAction, setConversationAction] = useState<{ type: 'clear' | 'remove'; chat: Chat } | null>(null);
  const [mutatingConversation, setMutatingConversation] = useState(false);
  const conversationMutation = useRef(false);
  const [conversationActionError, setConversationActionError] = useState('');
  const [addingUnknown, setAddingUnknown] = useState(false);
  const addingContactRef = useRef(false);
  const [searchMessages, setSearchMessages] = useState(false);
  const [messageQuery, setMessageQuery] = useState('');
  const [messageMatchIndex, setMessageMatchIndex] = useState(0);
  const [preview, setPreview] = useState<{ chat: Chat; loading: boolean; error: string; message?: Message } | null>(null);
  const previewController = useRef<AbortController | null>(null);

  const [
    detailsModal,
    setDetailsModal,
  ] = useState<{
    chatId: number;
    messageId: number;
    analysis: AIAnalysis;
    senderId?: number;
    senderStatus?: string;
    content?: string;
    refreshing: boolean;
    refreshError?: string | null;
  } | null>(null);

  const [
    mobileChatSelected,
    setMobileChatSelected,
  ] = useState(false);

  const routeRequestRef = useRef(0);
  const routeMetadataControllerRef = useRef<AbortController | null>(null);
  const chatSelectionRequestRef = useRef(0);
  const routeLoadHandoffRef = useRef<{ chatId: number; userId: number } | null>(null);
  const chatListRequestRef = useRef(0);
  const analysisRefreshInProgressRef = useRef(false);
  const messageSnapshotVersionRef = useRef(0);
  const [refreshingAnalysisMessageId, setRefreshingAnalysisMessageId] = useState<number | null>(null);
  const messageProgressRequestRef = useRef(0);
  const analysisProgressControllerRef = useRef<AbortController | null>(null);
  const analysisProgressChatIdRef = useRef<number | null>(null);
  const analysisProgressRef = useRef<AnalysisProgressSnapshot | null>(null);
  const analysisProgressErrorRef = useRef<{ chatId: number; message: string } | null>(null);
  const lastAnalysisJobPollMessageIdRef = useRef(new Map<number, number>());
  const pendingTextSendIdsRef = useRef(new Map<string, string>());
  const pendingAttachmentSendIdsRef = useRef(new Map<string, string>());
  const messagesContainerRef = useRef<HTMLDivElement>(null);
  const messagesContentRef = useRef<HTMLDivElement>(null);
  const activeChatIdRef = useRef<number | null>(null);
  const conversationHeadingRef = useRef<HTMLHeadingElement>(null);
  const conversationDirectoryRef = useRef<HTMLDivElement>(null);
  const returnFocusChatIdRef = useRef<number | null>(null);
  const messagesLoadedChatIdRef = useRef<number | null>(null);
  const messagesRef = useRef(messages);
  const olderHistoryRef = useRef<{ chatId: number; hasMore: boolean; cursor: number | null; loading: boolean }>({ chatId: 0, hasMore: false, cursor: null, loading: false });
  const olderPageLoaderRef = useRef<() => void>(() => {});
  const olderPageControllerRef = useRef<AbortController | null>(null);
  const pendingScrollRestoreRef = useRef<{ chatId: number; height: number; top: number } | null>(null);
  activeChatIdRef.current = activeChat?.chat_id ?? null;
  messagesLoadedChatIdRef.current = messagesLoadedForChatId;
  messagesRef.current = messages;
  analysisProgressRef.current = analysisProgress;
  analysisProgressErrorRef.current = analysisProgressError;

  useEffect(() => {
    setDetailsModal(null);
    setSearchMessages(false); setMessageQuery(''); setMessageMatchIndex(0);
    const frame = window.requestAnimationFrame(() => {
      if (activeChatIdRef.current !== null) {
        conversationHeadingRef.current?.focus({ preventScroll: true });
      } else if (returnFocusChatIdRef.current !== null) {
        conversationDirectoryRef.current?.querySelector<HTMLButtonElement>(
          `[data-chat-id="${returnFocusChatIdRef.current}"] .conversation-select`,
        )?.focus({ preventScroll: true });
        returnFocusChatIdRef.current = null;
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [activeChat?.chat_id]);
  useEffect(() => () => { previewController.current?.abort(); }, []);
  useEffect(() => {
    setPreview(null); previewController.current?.abort();
    setConversationAction(null); setConversationActionError('');
  }, [user?.user_id, isUnknownSection]);
  const nearBottomRef = useRef(true);
  const lastScrollChatIdRef = useRef<number | null>(null);
  const initialScrollChatIdRef = useRef<number | null>(null);

  const scrollToLatestMessages = useCallback((behavior: ScrollBehavior = 'auto') => {
    const container = messagesContainerRef.current;
    if (!container) return;

    // Scroll only the chat pane. scrollIntoView can also move the page itself.
    container.scrollTo({
      top: container.scrollHeight,
      behavior,
    });
    nearBottomRef.current = true;
    setShowLatestMessagesButton(false);
  }, []);

  const handleMessagesScroll = useCallback(() => {
    const container = messagesContainerRef.current;
    if (!container) return;

    const distanceFromBottom =
      container.scrollHeight - container.scrollTop - container.clientHeight;
    const nearBottom = distanceFromBottom <= 96;
    nearBottomRef.current = nearBottom;
    setShowLatestMessagesButton(!nearBottom);
    if (container.scrollTop <= 64 && initialScrollChatIdRef.current === null) olderPageLoaderRef.current();
  }, []);

  useLayoutEffect(() => {
    const chatId = activeChat?.chat_id ?? null;
    if (chatId === lastScrollChatIdRef.current) return;

    lastScrollChatIdRef.current = chatId;
    initialScrollChatIdRef.current = chatId;
    nearBottomRef.current = true;
    setShowLatestMessagesButton(false);
  }, [activeChat?.chat_id]);

  useLayoutEffect(() => {
    const chatId = activeChat?.chat_id;
    if (
      !chatId ||
      messagesLoadedForChatId !== chatId ||
      !messagesContainerRef.current
    ) return;

    const restore = pendingScrollRestoreRef.current;
    if (restore?.chatId === chatId) {
      const container = messagesContainerRef.current;
      container.scrollTop = restore.top + container.scrollHeight - restore.height;
      pendingScrollRestoreRef.current = null;
      return;
    }
    if (initialScrollChatIdRef.current === chatId) {
      scrollToLatestMessages('auto');
      initialScrollChatIdRef.current = null;
      return;
    }

    if (nearBottomRef.current) {
      scrollToLatestMessages('auto');
    }
  }, [
    activeChat?.chat_id,
    analysisProgress,
    messagesLoadedForChatId,
    messages,
    scrollToLatestMessages,
  ]);

  useEffect(() => {
    const chatId = activeChat?.chat_id;
    const content = messagesContentRef.current;
    if (!chatId || !content || typeof ResizeObserver === 'undefined') return;

    const observer = new ResizeObserver(() => {
      if (activeChat?.chat_id !== chatId) return;
      if (messagesLoadedForChatId !== chatId) return;

      if (initialScrollChatIdRef.current === chatId) {
        scrollToLatestMessages('auto');
        initialScrollChatIdRef.current = null;
      } else if (nearBottomRef.current) {
        scrollToLatestMessages('auto');
      } else {
        setShowLatestMessagesButton(true);
      }
    });
    observer.observe(content);
    return () => observer.disconnect();
  }, [activeChat?.chat_id, messagesLoadedForChatId, scrollToLatestMessages]);

  const beginMessageProgressRequest = useCallback((chatId: number): MessageProgressRequest => {
    messageSnapshotVersionRef.current += 1;
    analysisProgressControllerRef.current?.abort();
    const id = ++messageProgressRequestRef.current;
    const controller = new AbortController();
    analysisProgressControllerRef.current = controller;
    analysisProgressChatIdRef.current = chatId;
    setAnalysisProgress(null);
    setAnalysisProgressError(null);
    let latestRevision = -1;
    return {
      id,
      controller,
      onProgress: (snapshot) => {
        if (
          id !== messageProgressRequestRef.current ||
          snapshot.chat_id !== chatId ||
          (snapshot.revision !== undefined && snapshot.revision <= latestRevision)
        ) return;

        if (snapshot.revision !== undefined) {
          latestRevision = snapshot.revision;
        }
        setAnalysisProgress(snapshot);
        setAnalysisProgressError(null);
      },
    };
  }, []);

  const endMessageProgressRequest = useCallback((request: MessageProgressRequest) => {
    if (request.id !== messageProgressRequestRef.current) return;
    if (analysisProgressControllerRef.current === request.controller) {
      analysisProgressControllerRef.current = null;
    }
  }, []);

  const resetAnalysisProgress = useCallback((chatId: number) => {
    if (analysisProgressChatIdRef.current !== chatId) return;
    messageProgressRequestRef.current += 1;
    analysisProgressControllerRef.current?.abort();
    analysisProgressControllerRef.current = null;
    analysisProgressChatIdRef.current = null;
    setAnalysisProgress(null);
    setAnalysisProgressError((current) => current?.chatId === chatId ? null : current);
  }, []);

  /*
   * ============================================================
   * LOCAL STORAGE KEYS
   * ============================================================
   */

  const getChatsStorageKey = useCallback(() => {
    if (!user) {
      return '';
    }

    return `securechat_chats_${user.user_id}`;
  }, [user]);

  /*
   * Load section membership from the server because contact trust is
   * directional and can change independently in another tab.
   */

  const refreshChats = useCallback(async (showLoading = true) => {
    if (!user) {
      return;
    }

    const requestId = ++chatListRequestRef.current;
    if (showLoading) {
      setLoadingChats(true);
    }
    setChatListError('');

    try {
      const serverChats = await chatService.getChats();
      if (requestId !== chatListRequestRef.current) {
        return;
      }

      setChats(serverChats);
      setActiveChat((current) => {
        if (!current) {
          return current;
        }
        const refreshedChat = serverChats.find(
          (chat) => chat.chat_id === current.chat_id
        );
        return refreshedChat ? { ...current, ...refreshedChat } : current;
      });
    } catch (error) {
      if (requestId !== chatListRequestRef.current) {
        return;
      }

      setChatListError(
        error instanceof Error
          ? error.message
          : 'Could not load conversations from the server.'
      );
    } finally {
      if (requestId === chatListRequestRef.current) {
        setLoadingChats(false);
      }
    }
  }, [user]);

  useEffect(() => {
    if (!user) {
      chatListRequestRef.current += 1;
      setChats([]);
      setLoadingChats(false);
      setChatListError('');
      setChatsLoadedForUser(null);
      return;
    }

    setChatsLoadedForUser(null);
    setChatListError('');
    const cached = chatService.getCachedChats();
    setChats(cached ?? []);
    setLoadingChats(!cached);
    setChatsLoadedForUser(user.user_id);
    void refreshChats(!cached);

    return () => {
      chatListRequestRef.current += 1;
    };
  }, [user, refreshChats]);

  useEffect(() => {
    if (!user) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (document.visibilityState === 'visible') void refreshChats(false);
      }, 40);
    };
    window.addEventListener('securechat:conversations-changed', refresh);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('securechat:conversations-changed', refresh);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [user, refreshChats]);

  /*
   * ============================================================
   * SAVE CHATS
   * ============================================================
   */

  useEffect(() => {
    if (!user) {
      return;
    }

    if (chatsLoadedForUser !== user.user_id) {
      return;
    }

    const storageKey =
      getChatsStorageKey();

    if (!storageKey) {
      return;
    }

    try {
      localStorage.setItem(
        storageKey,
        JSON.stringify(chats)
      );
    } catch {
      // Ignore localStorage failures.
    }
  }, [
    chats,
    user,
    chatsLoadedForUser,
    getChatsStorageKey,
  ]);

  /*
   * ============================================================
   * LOAD MESSAGES FROM BACKEND
   *
   * Message reads are snapshots. Persisted job state is fetched separately.
   *
   * ============================================================
   */

  const loadMessages = useCallback(
    async (
      chatId: number
    ): Promise<Message[]> => {
      if (
        !Number.isInteger(chatId) ||
        chatId <= 0
      ) {
        setMessageError(
          'Invalid chat ID.'
        );

        setMessages([]);
        setMessagesLoadedForChatId(null);

        return [];
      }

      const progressRequest = beginMessageProgressRequest(chatId);
      let messageSnapshotLoaded = false;
      setLoadingMessages(true);
      setMessageError('');

      try {
        const page = await chatService.getMessagePage(chatId, {
          signal: progressRequest.controller.signal,
          timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
        });
        const result = page.messages;
        olderHistoryRef.current = { chatId, hasMore: page.hasMore, cursor: page.nextBeforeMessageId, loading: false };

        if (progressRequest.id !== messageProgressRequestRef.current) {
          return [];
        }

        setMessages(result);
        setMessagesLoadedForChatId(chatId);
        setLoadingMessages(false);
        messageSnapshotLoaded = true;

        try {
          const jobs = await chatService.getAnalysisJobs(chatId, {
            signal: progressRequest.controller.signal,
            timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
          });
          if (progressRequest.id === messageProgressRequestRef.current) {
            progressRequest.onProgress(jobs);
            lastAnalysisJobPollMessageIdRef.current.set(
              chatId,
              result.reduce((latest, message) => Math.max(latest, message.message_id), 0),
            );
          }
        } catch (error) {
          if (!progressRequest.controller.signal.aborted && progressRequest.id === messageProgressRequestRef.current) {
            setAnalysisProgress(null);
            lastAnalysisJobPollMessageIdRef.current.delete(chatId);
            setAnalysisProgressError({
              chatId,
              message: error instanceof Error
                ? `Could not verify analysis status: ${error.message}`
                : 'Could not verify analysis status. Try refreshing the conversation.',
            });
          }
        }

        if (progressRequest.id !== messageProgressRequestRef.current ||
            progressRequest.controller.signal.aborted || activeChatIdRef.current !== chatId) {
          return result;
        }
        const lastVisibleMessage = result[result.length - 1];
        if (
          document.visibilityState === 'visible' &&
          lastVisibleMessage
        ) {
          try {
            await chatService.markChatRead(
              chatId,
              lastVisibleMessage.message_id,
            );
            void refreshUnreadCounts();
          } catch (error) {
            addToast(
              'error',
              error instanceof Error
                ? `Messages loaded, but read status could not be saved: ${error.message}`
                : 'Messages loaded, but read status could not be saved.'
            );
          }
        }

        return result;
      } catch (error) {
        if (progressRequest.id !== messageProgressRequestRef.current) {
          return [];
        }
        if (progressRequest.controller.signal.aborted) {
          return [];
        }
        if (import.meta.env.DEV) {
          console.error('Failed to load chat messages:', error);
        }
        const message =
          error instanceof Error
            ? error.message
            : 'Failed to load messages.';

        if (messageSnapshotLoaded) {
          setMessageError('');
          setAnalysisProgress(null);
          setAnalysisProgressError({
            chatId,
            message: `Could not verify analysis status: ${message}`,
          });
        } else {
          setAnalysisProgress(null);
          setAnalysisProgressError(null);
          setMessageError(message);
          setMessages([]);
          setMessagesLoadedForChatId(null);
        }

        return [];
      } finally {
        if (progressRequest.id === messageProgressRequestRef.current) {
          setLoadingMessages(false);
          endMessageProgressRequest(progressRequest);
        }
      }
    },
    [
      addToast,
      refreshUnreadCounts,
      beginMessageProgressRequest,
      endMessageProgressRequest,
    ]
  );

  const refreshAnalysisDetails = useCallback(
    async (chatId: number, messageId: number) => {
      if (analysisRefreshInProgressRef.current) return;
      analysisRefreshInProgressRef.current = true;
      setRefreshingAnalysisMessageId(messageId);
      setDetailsModal((current) =>
        current?.messageId === messageId
          ? { ...current, refreshing: true, refreshError: null }
          : current,
      );

      const progressRequest = beginMessageProgressRequest(chatId);
      try {
        const refreshedMessage = await chatService.refreshAnalysis(messageId, {
          signal: progressRequest.controller.signal,
          onProgress: progressRequest.onProgress,
        });
        if (
          progressRequest.controller.signal.aborted ||
          progressRequest.id !== messageProgressRequestRef.current
        ) return;
        messageSnapshotVersionRef.current += 1;
        if (activeChatIdRef.current === chatId) {
          setMessages((current) =>
            current.some((item) => item.message_id === messageId && item.chat_id === chatId)
              ? current.map((item) =>
                  item.message_id === messageId && item.chat_id === chatId
                    ? { ...item, ...refreshedMessage }
                    : item,
                )
              : current,
          );
        }

        const isIncomplete = refreshedMessage.analysis?.analysis_status === 'incomplete'
          || refreshedMessage.analysis?.analysis_status === 'failed'
          || refreshedMessage.analysis?.processing_status === 'partial'
          || refreshedMessage.analysis?.refresh_attempt?.status === 'failed';
        const incompleteMessage = refreshedMessage.analysis?.refresh_attempt?.error || refreshedMessage.analysis?.explanation
          || 'Analysis is still incomplete. Do not treat this content as cleared or safe.';
        setDetailsModal((current) => current?.messageId === messageId
          ? {
              ...current,
              analysis: refreshedMessage.analysis ?? current.analysis,
              content: refreshedMessage.content ?? refreshedMessage.message_text ?? current.content,
              senderStatus: refreshedMessage.sender_status ?? current.senderStatus,
              refreshing: false,
              refreshError: isIncomplete ? incompleteMessage : null,
            }
          : current);

        if (!progressRequest.controller.signal.aborted && activeChatIdRef.current === chatId) {
          addToast(
            isIncomplete ? 'warning' : 'success',
            isIncomplete ? 'Analysis remains incomplete. Treat this message as unverified.' : 'Security analysis refreshed successfully.',
          );
        }
      } catch (error) {
        if (progressRequest.controller.signal.aborted) return;
        const errorMessage = error instanceof Error
          ? error.message
          : 'Could not refresh the security analysis. Retry when the service is available.';
        setDetailsModal((current) =>
          current?.messageId === messageId
            ? { ...current, refreshing: false, refreshError: errorMessage }
            : current,
        );
        if (!progressRequest.controller.signal.aborted && activeChatIdRef.current === chatId) {
          addToast('error', errorMessage);
        }
      } finally {
        endMessageProgressRequest(progressRequest);
        analysisRefreshInProgressRef.current = false;
        setRefreshingAnalysisMessageId((current) => current === messageId ? null : current);
      }
    },
    [addToast, beginMessageProgressRequest, endMessageProgressRequest],
  );

  /*
   * ============================================================
   * SAVE A REAL BACKEND CHAT
   * ============================================================
   */

  const saveChat = useCallback(
    (chat: Chat) => {
      setChats(
        (previous) => {
          const withoutDuplicate =
            previous.filter(
              (item) =>
                item.chat_id !==
                chat.chat_id
            );

          return [
            chat,
            ...withoutDuplicate,
          ];
        }
      );
    },
    []
  );

  /*
   * ============================================================
   * OPEN CHAT
   *
   * This function is the important fix.
   *
   * It does NOT depend on the chat already being rendered
   * in ChatList.
   * ============================================================
   */

  const openChat = useCallback(
    async (
      chat: Chat,
      updateUrl = true
    ) => {
      const selectionRequestId = ++chatSelectionRequestRef.current;
      const numericChatId =
        Number(chat.chat_id);

      const numericParticipantId =
        chat.participant_id !==
        undefined
          ? Number(
              chat.participant_id
            )
          : undefined;

      if (
        !Number.isInteger(
          numericChatId
        ) ||
        numericChatId <= 0
      ) {
        addToast(
          'error',
          'Invalid chat ID.'
        );

        return;
      }

      if (
        numericParticipantId ===
          undefined ||
        !Number.isInteger(
          numericParticipantId
        ) ||
        numericParticipantId <= 0
      ) {
        addToast(
          'error',
          'This conversation has no valid participant.'
        );

        return;
      }

      const normalizedChat: Chat = {
        ...chat,
        chat_id:
          numericChatId,
        participant_id:
          numericParticipantId,
      };

      // A directory selection supersedes any unfinished direct-URL lookup.
      routeRequestRef.current += 1;
      routeMetadataControllerRef.current?.abort();

      initialScrollChatIdRef.current = numericChatId;
      nearBottomRef.current = true;
      setShowLatestMessagesButton(false);

      /*
       * Set active chat BEFORE waiting for the backend.
       * This guarantees the UI opens immediately.
       */
      setActiveChat(
        normalizedChat
      );

      setMobileChatSelected(true);

      setMessageError('');

      saveChat(normalizedChat);

      /*
       * Load actual messages from backend.
       */
      const loading = loadMessages(numericChatId);
      if (selectionRequestId !== chatSelectionRequestRef.current) return;
      if (updateUrl) {
        routeLoadHandoffRef.current = {
          chatId: numericChatId,
          userId: user?.user_id ?? 0,
        };
        navigate(
          `${isUnknownSection ? '/unknown' : '/chats'}/${numericChatId}`,
          {
            replace: false,
          }
        );
      }
      await loading;
    },
    [
      addToast,
      saveChat,
      loadMessages,
      navigate,
      isUnknownSection,
      user?.user_id,
    ]
  );

  /*
   * ============================================================
   * OPEN CHAT DIRECTLY FROM URL
   *
   * IMPORTANT FIX:
   *
   * We NO LONGER require chats.length > 0.
   *
   * /chats/3 is authoritative.
   * ============================================================
   */

  const openRouteChat = useCallback(
    async () => {
      const routeTargetId = Number(routeChatId);
      const routeHandoff = routeLoadHandoffRef.current;
      if (
        user &&
        Number.isInteger(routeTargetId) &&
        routeHandoff?.chatId === routeTargetId &&
        routeHandoff.userId === user.user_id &&
        activeChatIdRef.current === routeTargetId
      ) {
        routeLoadHandoffRef.current = null;
        setMobileChatSelected(true);
        return;
      }

      routeLoadHandoffRef.current = null;
      const requestId = ++routeRequestRef.current;
      chatSelectionRequestRef.current += 1;
      routeMetadataControllerRef.current?.abort();
      const metadataController = new AbortController();
      routeMetadataControllerRef.current = metadataController;

      if (!user || !routeChatId) {
        setActiveChat(null);
        setMessages([]);
        setMessagesLoadedForChatId(null);
        setMessageError('');
        setAnalysisProgress(null);
        setAnalysisProgressError(null);
        setMobileChatSelected(false);
        setLoadingMessages(false);
        return;
      }

      const numericChatId = Number(routeChatId);

      if (!Number.isInteger(numericChatId) || numericChatId <= 0) {
        setActiveChat(null);
        setMessages([]);
        setMessagesLoadedForChatId(null);
        setMessageError('Invalid chat ID in URL.');
        setAnalysisProgress(null);
        setAnalysisProgressError(null);
        setMobileChatSelected(false);
        setLoadingMessages(false);
        return;
      }

      initialScrollChatIdRef.current = numericChatId;
      nearBottomRef.current = true;
      setShowLatestMessagesButton(false);
      setActiveChat(null);
      setMessages([]);
      setMessagesLoadedForChatId(null);

      setMessageError('');
      setAnalysisProgressError(null);
      const cachedPage = chatService.getCachedMessagePage(numericChatId);
      const cachedChat = chatService.getCachedChats()?.find((chat) => chat.chat_id === numericChatId);
      if (cachedPage && cachedChat) {
        setActiveChat(cachedChat);
        setMessages(cachedPage.messages);
        setMessagesLoadedForChatId(numericChatId);
        setMobileChatSelected(true);
        olderHistoryRef.current = { chatId: numericChatId, hasMore: cachedPage.hasMore, cursor: cachedPage.nextBeforeMessageId, loading: false };
      }
      setLoadingMessages(!cachedPage);
      let messageSnapshotLoaded = false;
      let loadedMessages: Message[] = [];

      try {
        // The URL selects the chat; server metadata is authoritative.
        const recoveredChat = await chatService.getChat(
          numericChatId,
          user.user_id,
          { signal: metadataController.signal },
        );

        if (requestId !== routeRequestRef.current) {
          return;
        }

        const participantId = recoveredChat.participant_id;
        if (
          participantId === undefined ||
          !Number.isInteger(participantId) ||
          participantId <= 0
        ) {
          throw new Error('Backend returned an invalid participant ID.');
        }

        setActiveChat(recoveredChat);
        setMobileChatSelected(true);
        saveChat(recoveredChat);

        const belongsInUnknown =
          recoveredChat.classification === 'unknown_sender';
        if (belongsInUnknown !== isUnknownSectionRef.current) {
          navigate(
            `${belongsInUnknown ? '/unknown' : '/chats'}/${numericChatId}`,
            { replace: true },
          );
        }

        const progressRequest = beginMessageProgressRequest(numericChatId);
        try {
          const page = await chatService.getMessagePage(numericChatId, {
            signal: progressRequest.controller.signal,
            timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
          });
          loadedMessages = page.messages;
          olderHistoryRef.current = { chatId: numericChatId, hasMore: page.hasMore, cursor: page.nextBeforeMessageId, loading: false };

          if (
            requestId !== routeRequestRef.current ||
            progressRequest.id !== messageProgressRequestRef.current
          ) {
            return;
          }

          setMessages(loadedMessages);
          setMessagesLoadedForChatId(numericChatId);
          setLoadingMessages(false);
          messageSnapshotLoaded = true;

          try {
            const jobs = await chatService.getAnalysisJobs(numericChatId, {
              signal: progressRequest.controller.signal,
              timeoutMs: ANALYSIS_PROGRESS_REQUEST_TIMEOUT_MS,
            });
            if (
              requestId === routeRequestRef.current &&
              progressRequest.id === messageProgressRequestRef.current
            ) {
              progressRequest.onProgress(jobs);
              lastAnalysisJobPollMessageIdRef.current.set(
                numericChatId,
                loadedMessages.reduce((latest, message) => Math.max(latest, message.message_id), 0),
              );
            }
          } catch (error) {
            if (
              !progressRequest.controller.signal.aborted &&
              requestId === routeRequestRef.current &&
              progressRequest.id === messageProgressRequestRef.current
            ) {
              setAnalysisProgress(null);
              setAnalysisProgressError({
                chatId: numericChatId,
                message: error instanceof Error
                  ? `Could not verify analysis status: ${error.message}`
                  : 'Could not verify analysis status. Try refreshing the conversation.',
              });
            }
          }
        } finally {
          endMessageProgressRequest(progressRequest);
        }

        if (requestId !== routeRequestRef.current) {
          return;
        }

        const lastVisibleMessage = loadedMessages[loadedMessages.length - 1];
        if (
          document.visibilityState === 'visible' &&
          lastVisibleMessage
        ) {
          try {
            await chatService.markChatRead(
              numericChatId,
              lastVisibleMessage.message_id,
            );
            void refreshUnreadCounts();
          } catch (error) {
            addToast(
              'error',
              error instanceof Error
                ? `Messages loaded, but read status could not be saved: ${error.message}`
                : 'Messages loaded, but read status could not be saved.'
            );
          }
        }
      } catch (error) {
        if (requestId !== routeRequestRef.current) {
          return;
        }

        if (import.meta.env.DEV) {
          console.error('Failed to open chat conversation:', error);
        }

        const message = error instanceof Error
          ? error.message
          : 'Failed to open conversation.';

        if (messageSnapshotLoaded) {
          setMessageError('');
          setAnalysisProgress(null);
          setAnalysisProgressError({
            chatId: numericChatId,
            message: `Could not verify analysis status: ${message}`,
          });
        } else {
          setAnalysisProgress(null);
          setAnalysisProgressError(null);
          setActiveChat(null);
          setMessages([]);
          setMessagesLoadedForChatId(null);
          setMessageError(message);
        }
      } finally {
        if (requestId === routeRequestRef.current) {
          setLoadingMessages(false);
        }
      }
    },
    [
      user,
      routeChatId,
      saveChat,
      navigate,
      refreshUnreadCounts,
      addToast,
      beginMessageProgressRequest,
      endMessageProgressRequest,
    ]
  );
  /*
   * ============================================================
   * RUN URL CHAT OPEN
   * ============================================================
   */

  const realtimeChatId = activeChat?.chat_id;
  useEffect(() => {
    void openRouteChat();
    return () => {
      routeRequestRef.current += 1;
      routeMetadataControllerRef.current?.abort();
      if (routeLoadHandoffRef.current?.chatId === activeChatIdRef.current) return;
      messageProgressRequestRef.current += 1;
      analysisProgressControllerRef.current?.abort();
      analysisProgressControllerRef.current = null;
    };
  }, [openRouteChat]);

  useEffect(() => {
    if (!routeChatId || !activeChat?.classification) {
      return;
    }

    const shouldBeUnknown =
      activeChat.classification === 'unknown_sender';
    if (shouldBeUnknown !== isUnknownSection) {
      navigate(
        `${shouldBeUnknown ? '/unknown' : '/chats'}/${routeChatId}`,
        { replace: true },
      );
    }
  }, [
    activeChat?.classification,
    routeChatId,
    isUnknownSection,
    navigate,
  ]);

  useEffect(() => {
    const chatId = Number(realtimeChatId);
    if (!Number.isSafeInteger(chatId) || chatId <= 0 || messagesLoadedForChatId !== chatId) return;
    let cancelled = false;
    let inFlight = false;
    const pendingWork = createMessageSyncWork();
    let readWatermark = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    const snapshotIsCurrent = (snapshot: { chatId: number; version: number }) => canApplyMessageSnapshot(
      snapshot, { chatId: activeChatIdRef.current, version: messageSnapshotVersionRef.current }, cancelled,
    );
    const applyPage = (page: Awaited<ReturnType<typeof chatService.getMessagePage>>, snapshot: { chatId: number; version: number }, reset = false) => {
      if (!snapshotIsCurrent(snapshot)) return false;
      setMessages((current) => {
        if (!snapshotIsCurrent(snapshot)) return current;
        const retained = page.clearedBeforeMessageId > 0 && current.some((message) => message.message_id <= page.clearedBeforeMessageId)
          ? current.filter((message) => message.message_id > page.clearedBeforeMessageId) : current;
        return mergeMessagePage(reset ? [] : retained, page.messages);
      });
      const newest = page.messages[page.messages.length - 1];
      if (newest && document.visibilityState === 'visible' && newest.message_id > readWatermark) {
        readWatermark = newest.message_id;
        void chatService.markChatRead(chatId, newest.message_id).then(() => refreshUnreadCounts()).catch((error) => {
          if (!cancelled) { readWatermark = 0; setMessageError(error instanceof Error ? error.message : 'Could not save read status.'); }
        });
      }
      return true;
    };
    const synchronize = async () => {
      if (cancelled || inFlight || document.visibilityState === 'hidden') return;
      inFlight = true;
      let batch: MessageSyncWork | undefined;
      try {
        batchLoop: while (!cancelled && activeChatIdRef.current === chatId && hasMessageSyncWork(pendingWork)) {
          batch = takeMessageSyncWork(pendingWork);
          const { delta, recent, reset, jobs, analysisIds } = batch;
          const snapshot = { chatId, version: messageSnapshotVersionRef.current };
          const retryObsoleteSnapshot = () => {
            restoreMessageSyncWork(pendingWork, batch!);
            pendingWork.recent = true;
            pendingWork.reset = true;
            pendingWork.jobs = true;
          };
          const afterAtStart = messagesRef.current.reduce((id, message) => Math.max(id, message.message_id), 0);
          if (recent) {
            const page = await chatService.getMessagePage(chatId, { signal: controller.signal, force: true });
            if (!applyPage(page, snapshot, reset)) { retryObsoleteSnapshot(); continue; }
            if (reset) olderHistoryRef.current = { chatId, hasMore: page.hasMore, cursor: page.nextBeforeMessageId, loading: false };
          }
          if (delta) {
            let after = afterAtStart;
            let hasMore = true;
            while (hasMore && !cancelled) {
              const page = await chatService.getMessagePage(chatId, { signal: controller.signal, afterMessageId: after });
              if (!applyPage(page, snapshot)) { retryObsoleteSnapshot(); continue batchLoop; }
              const latest = page.messages.reduce((id, message) => Math.max(id, message.message_id), after);
              hasMore = page.hasMore && latest > after;
              after = latest;
            }
          }
          for (const messageId of analysisIds) {
            if (!messagesRef.current.some((message) => message.message_id === messageId)) continue;
            const page = await chatService.getMessagePage(chatId, { signal: controller.signal, afterMessageId: messageId - 1, limit: 1 });
            if (!applyPage(page, snapshot)) { retryObsoleteSnapshot(); continue batchLoop; }
          }
          if (jobs && !analysisRefreshInProgressRef.current) {
            const jobSnapshot = await chatService.getAnalysisJobs(chatId, { signal: controller.signal });
            if (!snapshotIsCurrent(snapshot)) { retryObsoleteSnapshot(); continue; }
            if (!cancelled && activeChatIdRef.current === chatId) {
              if (!analysisProgressRef.current || analysisProgressFingerprint(jobSnapshot) !== analysisProgressFingerprint(analysisProgressRef.current)) {
                analysisProgressRef.current = jobSnapshot;
                setAnalysisProgress(jobSnapshot);
              }
              setAnalysisProgressError(null);
              lastAnalysisJobPollMessageIdRef.current.set(chatId, messagesRef.current.reduce((id, message) => Math.max(id, message.message_id), 0));
            }
          }
          batch = undefined;
        }
        if (!cancelled) setMessageError('');
      } catch (error) {
        if (!cancelled && !controller.signal.aborted) {
          setMessageError(error instanceof Error ? error.message : 'Could not synchronize messages.');
          if (batch) restoreMessageSyncWork(pendingWork, batch);
          pendingWork.delta = true;
          timer = setTimeout(() => { void synchronize(); }, 3_000);
        }
      } finally { inFlight = false; }
    };
    const schedule = () => {
      clearTimeout(timer);
      timer = setTimeout(() => { void synchronize(); }, 35);
    };
    const unsubscribe = realtimeService.subscribe((event) => {
      if (event.type === 'ready') { pendingWork.delta = true; pendingWork.recent = true; pendingWork.jobs = true; schedule(); }
      if (event.chat_id !== undefined && event.chat_id !== chatId) return;
      if (event.type === 'message.created') { pendingWork.delta = true; pendingWork.jobs = true; schedule(); }
      if (event.type === 'chat.changed') {
        messageSnapshotVersionRef.current += 1;
        olderPageControllerRef.current?.abort();
        pendingWork.recent = true; pendingWork.reset = true; pendingWork.jobs = true; schedule();
      }
      if (event.type === 'analysis.updated') {
        pendingWork.jobs = true;
        if (event.message_id && event.status && !['queued', 'running'].includes(event.status)) pendingWork.analysisIds.add(event.message_id);
        schedule();
      }
      if (event.type === 'report.changed' && event.message_id) { pendingWork.analysisIds.add(event.message_id); pendingWork.jobs = true; schedule(); }
    });
    const onVisible = () => {
      if (document.visibilityState !== 'visible') return;
      pendingWork.delta = true; pendingWork.recent = true; pendingWork.jobs = true; schedule();
    };
    // Recover missed events when a cached conversation is mounted after navigation.
    pendingWork.delta = true;
    pendingWork.recent = true;
    schedule();
    const fallback = setInterval(() => {
      if (!realtimeService.isConnected()) { pendingWork.delta = true; pendingWork.recent = true; pendingWork.jobs = true; schedule(); }
    }, 15_000);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      cancelled = true;
      controller.abort();
      clearTimeout(timer);
      clearInterval(fallback);
      unsubscribe();
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [messagesLoadedForChatId, realtimeChatId, refreshUnreadCounts, user?.user_id]);

  olderPageLoaderRef.current = () => {
    const history = olderHistoryRef.current;
    const chatId = activeChatIdRef.current;
    if (!chatId || history.chatId !== chatId || history.loading || !history.hasMore || !history.cursor) return;
    history.loading = true;
    const controller = new AbortController();
    const snapshot = { chatId, version: messageSnapshotVersionRef.current };
    const snapshotIsCurrent = () => canApplyMessageSnapshot(snapshot,
      { chatId: activeChatIdRef.current, version: messageSnapshotVersionRef.current }, controller.signal.aborted);
    olderPageControllerRef.current?.abort();
    olderPageControllerRef.current = controller;
    void chatService.getMessagePage(chatId, { signal: controller.signal, beforeMessageId: history.cursor }).then((page) => {
      if (!snapshotIsCurrent()) return;
      const container = messagesContainerRef.current;
      if (container) pendingScrollRestoreRef.current = { chatId, height: container.scrollHeight, top: container.scrollTop };
      history.hasMore = page.hasMore;
      history.cursor = page.nextBeforeMessageId;
      nearBottomRef.current = false;
      setMessages((current) => snapshotIsCurrent()
        ? mergeMessagePage(current.filter((message) => message.message_id > page.clearedBeforeMessageId), page.messages) : current);
    }).catch((error) => {
      if (!controller.signal.aborted && activeChatIdRef.current === chatId) setMessageError(error instanceof Error ? error.message : 'Could not load older messages.');
    }).finally(() => { history.loading = false; });
  };
  useEffect(() => () => { olderPageControllerRef.current?.abort(); }, [realtimeChatId]);

  /*
   * ============================================================
   * START NEW CHAT
   *
   * Called by Contacts page.
   * ============================================================
   */

  const startNewChat =
    useCallback(
      async (
        recipientId: number,
        recipientName?: string
      ) => {
        const selectionRequestId = ++chatSelectionRequestRef.current;
        if (!user) {
          return;
        }

        const numericRecipientId =
          Number(recipientId);

        if (
          !Number.isInteger(
            numericRecipientId
          ) ||
          numericRecipientId <= 0
        ) {
          addToast(
            'error',
            'Invalid contact ID.'
          );

          return;
        }

        if (
          numericRecipientId ===
          user.user_id
        ) {
          addToast(
            'warning',
            'You cannot start a chat with yourself.'
          );

          return;
        }

        /*
         * Reuse an existing local chat.
         */
        const existingChat =
          chats.find(
            (chat) =>
              Number(
                chat.participant_id
              ) ===
              numericRecipientId
          );

        if (existingChat) {
          await openChat(
            existingChat,
            true
          );

          return;
        }

        try {
          addToast(
            'info',
            'Creating secure conversation...'
          );

          /*
           * CREATE REAL BACKEND CHAT.
           */
          const response =
            await chatService.createChat(
              user.user_id,
              numericRecipientId
            );

          const realChatId =
            Number(
              response.chat_id
            );

          if (
            !Number.isInteger(
              realChatId
            ) ||
            realChatId <= 0
          ) {
            throw new Error(
              'Backend returned an invalid chat ID.'
            );
          }

          const newChat:
            Chat = {
              chat_id:
                realChatId,

              participant_id:
                numericRecipientId,

              participant_name:
                recipientName ||
                `User ${numericRecipientId}`,

              participant_username:
                recipientName ||
                `User ${numericRecipientId}`,

              classification:
                'saved_contact',

              last_message:
                '',

              last_message_time:
                undefined,

              unread_count:
                0,
            };

          if (selectionRequestId !== chatSelectionRequestRef.current) {
            return;
          }

          /*
           * Store immediately.
           * This survives route changes/remounts.
           */
          saveChat(newChat);

          /*
           * Open immediately.
           */
          setActiveChat(
            newChat
          );

          initialScrollChatIdRef.current = realChatId;
          nearBottomRef.current = true;
          setShowLatestMessagesButton(false);

          setMobileChatSelected(
            true
          );

          setMessages([]);
          setMessagesLoadedForChatId(null);
          setMessageError('');

          /*
           * Now load messages.
           */
          await loadMessages(
            realChatId
          );

          if (selectionRequestId !== chatSelectionRequestRef.current) {
            return;
          }

          /*
           * Navigate only after activeChat
           * has been established.
           */
          routeLoadHandoffRef.current = {
            chatId: realChatId,
            userId: user.user_id,
          };
          navigate(
            `/chats/${realChatId}`,
            {
              replace: false,
            }
          );

          addToast(
            'success',
            'Conversation ready.'
          );
        } catch (error) {
          const message =
            error instanceof Error
              ? error.message
              : 'Failed to create conversation.';

          addToast(
            'error',
            message
          );
        }
      },
      [
        user,
        chats,
        addToast,
        saveChat,
        loadMessages,
        navigate,
        openChat,
      ]
    );

  /*
   * ============================================================
   * CONTACTS → CHATS BRIDGE
   * ============================================================
   */

  useEffect(() => {
    const bridge =
      window as unknown as StartChatWindow;

    bridge.securechat_startChat =
      startNewChat;

    return () => {
      delete bridge.securechat_startChat;
    };
  }, [startNewChat]);

  /*
   * ============================================================
   * SEND TEXT MESSAGE
   * ============================================================
   */

  const handleSendMessage = async (text: string): Promise<boolean> => {
    if (!activeChat || !user || !text.trim() || sendInProgress.current || conversationMutation.current) return false;
    const chatId = activeChat.chat_id;
    if (messagesLoadedChatIdRef.current !== chatId) return false;
    const participantId = activeChat.participant_id;
    if (!Number.isSafeInteger(chatId) || !participantId || !Number.isSafeInteger(participantId)) {
      addToast('error', 'Invalid conversation.'); return false;
    }
    const senderId = user.user_id;
    const content = text.trim();
    const pendingSendKey = `${chatId}:${content}`;
    const clientMessageId = pendingTextSendIdsRef.current.get(pendingSendKey) ?? createClientMessageId();
    pendingTextSendIdsRef.current.set(pendingSendKey, clientMessageId);
    sendInProgress.current = true; setSending(true);
    try {
      const sent = await chatService.sendMessage(chatId, senderId, participantId, content, clientMessageId);
      pendingTextSendIdsRef.current.delete(pendingSendKey);
      if (currentUserIdRef.current !== senderId) return true;
      const message: Message = { ...sent, chat_id: chatId, sender_id: senderId, receiver_id: participantId, content, message_text: content, is_own: true };
      if (activeChatIdRef.current === chatId) {
        nearBottomRef.current = true;
        setMessages((previous) => mergeMessagePage(previous, [message]));
      }
      setChats((previous) => previous.map((chat) => chat.chat_id === chatId ? { ...chat, last_message: content, last_message_time: sent.timestamp || sent.sent_at } : chat));
      void refreshChats(false);
      return true;
    } catch (error) {
      if (currentUserIdRef.current === senderId) addToast('error', error instanceof Error ? error.message : 'Failed to send message.');
      return false;
    } finally { sendInProgress.current = false; setSending(false); }
  };

  const handleAttach = async (file: File): Promise<boolean> => {
    if (!activeChat || !user || sendInProgress.current || conversationMutation.current) return false;
    const chatId = activeChat.chat_id;
    if (messagesLoadedChatIdRef.current !== chatId) return false;
    const participantId = activeChat.participant_id;
    if (!Number.isSafeInteger(chatId) || !participantId || !Number.isSafeInteger(participantId)) {
      addToast('error', 'Invalid conversation.'); return false;
    }
    const senderId = user.user_id;
    const pendingSendKey = [chatId, file.name, file.size, file.lastModified, file.type].join(':');
    const clientMessageId = pendingAttachmentSendIdsRef.current.get(pendingSendKey) ?? createClientMessageId();
    pendingAttachmentSendIdsRef.current.set(pendingSendKey, clientMessageId);
    sendInProgress.current = true; setUploading(true); setUploadName(file.name);
    try {
      const sent = await chatService.sendAttachment(chatId, senderId, participantId, file, clientMessageId, '');
      pendingAttachmentSendIdsRef.current.delete(pendingSendKey);
      if (currentUserIdRef.current !== senderId) return true;
      const message: Message = { ...sent, chat_id: chatId, sender_id: senderId, receiver_id: participantId,
        content: file.name, message_text: file.name, is_own: true,
        attachment: { ...sent.attachment, file_name: file.name, file_type: file.type || 'application/octet-stream', file_size: file.size } };
      if (activeChatIdRef.current === chatId) {
        nearBottomRef.current = true;
        setMessages((previous) => mergeMessagePage(previous, [message]));
      }
      setChats((previous) => previous.map((chat) => chat.chat_id === chatId ? { ...chat, last_message: file.name, last_message_time: sent.timestamp || sent.sent_at } : chat));
      void refreshChats(false);
      addToast('success', 'Attachment sent.');
      return true;
    } catch (error) {
      if (currentUserIdRef.current === senderId) addToast('error', error instanceof Error ? error.message : 'Attachment could not be sent.');
      return false;
    } finally { sendInProgress.current = false; setUploading(false); setUploadName(''); }
  };

  /*
   * ============================================================
   * SCROLL TO LATEST MESSAGE
   * ============================================================
   */

  /*
   * ============================================================
   * ACTIVE CHAT STATUS
   * ============================================================
   */

  const activeParticipantId =
    activeChat?.participant_id;

  const isUnknownSender =
    activeChat?.classification !== undefined
      ? activeChat.classification === 'unknown_sender'
      : activeParticipantId !== undefined &&
        messages.some(
          (message) =>
            message.sender_id === activeParticipantId &&
            message.sender_status === 'unknown_sender'
        );

  const handleAddUnknownToContacts = async () => {
    if (!user || !activeChat?.participant_id || addingContactRef.current || conversationMutation.current) return;
    const chat = activeChat;
    const userId = user.user_id;
    addingContactRef.current = true;
    setAddingUnknown(true);
    try {
      await contactService.addContact(userId, chat.participant_id!);
      if (currentUserIdRef.current !== userId) return;
      await refreshChats(false);
      void refreshUnreadCounts();
      if (activeChatIdRef.current === chat.chat_id) navigate(`/chats/${chat.chat_id}`, { replace: true });
      addToast('success', 'Sender added to your contacts.');
    } catch (error) {
      if (currentUserIdRef.current === userId) addToast('error', error instanceof Error ? error.message : 'Could not add this sender to your contacts.');
    } finally {
      addingContactRef.current = false;
      setAddingUnknown(false);
    }
  };

  const confirmConversationAction = async () => {
    if (!conversationAction || !user || conversationMutation.current || sendInProgress.current) return;
    const { type, chat } = conversationAction;
    const userId = user.user_id;
    conversationMutation.current = true; setMutatingConversation(true); setConversationActionError('');
    chatListRequestRef.current += 1;
    try {
      if (type === 'clear') await chatService.clearChat(chat.chat_id);
      else await chatService.deleteChat(chat.chat_id);
      if (currentUserIdRef.current !== userId) return;
      resetAnalysisProgress(chat.chat_id);
      setConversationAction(null);
      if (activeChatIdRef.current === chat.chat_id) {
        routeRequestRef.current += 1;
        chatSelectionRequestRef.current += 1;
        routeLoadHandoffRef.current = null;
        messageSnapshotVersionRef.current += 1;
        olderPageControllerRef.current?.abort();
        setMessages([]); setMessagesLoadedForChatId(chat.chat_id); setLoadingMessages(false);
        setMessageError(''); setDetailsModal(null); setMessageQuery(''); setMessageMatchIndex(0);
        lastAnalysisJobPollMessageIdRef.current.delete(chat.chat_id);
        // Future incoming messages still need their persisted jobs polled after a clear.
        if (type === 'clear') analysisProgressChatIdRef.current = chat.chat_id;
        if (type === 'remove') {
          setActiveChat(null); setMobileChatSelected(false);
          navigate(isUnknownSection ? '/unknown' : '/chats', { replace: true });
        }
      }
      setChats((previous) => type === 'remove' ? previous.filter((item) => item.chat_id !== chat.chat_id)
        : previous.map((item) => item.chat_id === chat.chat_id ? { ...item, last_message: '', last_message_time: undefined, latest_incoming: null } : item));
      await refreshChats(false); void refreshUnreadCounts();
      addToast('success', type === 'clear' ? 'Your message history was cleared.' : 'Conversation removed from your list.');
    } catch (error) {
      if (currentUserIdRef.current === userId) setConversationActionError(error instanceof Error ? error.message : 'The conversation could not be updated.');
    } finally { conversationMutation.current = false; setMutatingConversation(false); }
  };
  const askConversationAction = (type: 'clear' | 'remove', chat: Chat) => {
    if (sendInProgress.current || conversationMutation.current || addingContactRef.current) return;
    setConversationActionError(''); setConversationAction({ type, chat });
  };
  const inspectIncoming = async (chat: Chat) => {
    previewController.current?.abort();
    const controller = new AbortController(); previewController.current = controller;
    setPreview({ chat, loading: true, error: '' });
    try {
      const snapshot = await chatService.getMessages(chat.chat_id, { signal: controller.signal,
        ...(chat.latest_incoming?.message_id ? { afterMessageId: chat.latest_incoming.message_id - 1, limit: 1 } : {}) });
      if (controller.signal.aborted) return;
      const incomingMessages = snapshot.filter((item) => item.sender_id === chat.participant_id);
      const message = incomingMessages.find((item) => item.message_id === chat.latest_incoming?.message_id)
        ?? incomingMessages[incomingMessages.length - 1];
      setPreview({ chat, loading: false, error: message ? '' : 'This received item is no longer available.', message });
    } catch (error) {
      if (!controller.signal.aborted) setPreview({ chat, loading: false, error: error instanceof Error ? error.message : 'The received item could not be loaded.' });
    }
  };

  /*
   * ============================================================
   * RENDER
   * ============================================================
   */

  const sectionChats = isUnknownSection
    ? selectUnknownSenderChats(chats)
    : chats.filter((chat) => chat.classification === 'saved_contact');
  const chatAnalysisProgress = analysisProgress?.chat_id === activeChat?.chat_id
    ? analysisProgress
    : null;
  // Initial snapshots replace the timeline; wait for one before allowing sends.
  const activeMessagesReady = Boolean(
    activeChat && messagesLoadedForChatId === activeChat.chat_id,
  );
  const visibleMessages = activeMessagesReady ? messages : [];
  const analysisJobsByMessageId = new Map<number, AnalysisProgressSnapshot['jobs'][number]>();
  for (const job of chatAnalysisProgress?.jobs ?? []) {
    const matchingMessage = visibleMessages.find(
      (message) => message.message_id === job.message_id,
    );
    if (
      matchingMessage &&
      matchingMessage.sender_status === 'unknown_sender' &&
      matchingMessage.sender_id !== user?.user_id &&
      !matchingMessage.is_own
    ) {
      analysisJobsByMessageId.set(job.message_id, job);
    }
  }
  const hasRunningAnalysis = [...analysisJobsByMessageId.values()].some((job) => job.status === 'running');
  const latestVisibleMessage = visibleMessages[visibleMessages.length - 1];
  const hasLoadingTail = Boolean(latestVisibleMessage &&
    analysisJobsByMessageId.get(latestVisibleMessage.message_id)?.status === 'running');

  useEffect(() => {
    const chatId = activeChat?.chat_id;
    const query = messageQuery.trim();
    if (!chatId || !activeMessagesReady || !searchMessages || !query) return;
    const controller = new AbortController();
    const timer = setTimeout(() => {
      void (async () => {
        let before: number | undefined;
        let more = true;
        while (more && !controller.signal.aborted) {
          const page = await chatService.getMessagePage(chatId, { signal: controller.signal, search: query, beforeMessageId: before });
          if (controller.signal.aborted || activeChatIdRef.current !== chatId) return;
          nearBottomRef.current = false;
          setMessages((current) => mergeMessagePage(current, page.messages));
          more = page.hasMore && page.nextBeforeMessageId !== null && page.nextBeforeMessageId !== before;
          before = page.nextBeforeMessageId ?? undefined;
        }
      })().catch((error) => {
        if (!controller.signal.aborted) setMessageError(error instanceof Error ? error.message : 'Could not search conversation history.');
      });
    }, 250);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [activeChat?.chat_id, activeMessagesReady, searchMessages, messageQuery]);

  const matchingMessageIds = useMemo(() => activeMessagesReady ? messageSearchIds(messages, messageQuery) : [], [activeMessagesReady, messages, messageQuery]);
  const currentMatchIndex = matchingMessageIds.length ? Math.min(messageMatchIndex, matchingMessageIds.length - 1) : 0;
  const currentMatchId = searchMessages ? matchingMessageIds[currentMatchIndex] : undefined;
  const matchingMessageSet = new Set(matchingMessageIds);
  const searchInputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (searchMessages) searchInputRef.current?.focus();
  }, [searchMessages]);
  useEffect(() => {
    if (currentMatchId === undefined) return;
    const container = messagesContainerRef.current;
    const match = container?.querySelector<HTMLElement>(`[data-message-id="${currentMatchId}"]`);
    if (!container || !match) return;
    nearBottomRef.current = false;
    container.scrollTo({ top: match.getBoundingClientRect().top - container.getBoundingClientRect().top + container.scrollTop - 24, behavior: 'auto' });
  }, [currentMatchId, searchMessages]);
  const moveMessageMatch = (direction: number) => {
    if (matchingMessageIds.length) setMessageMatchIndex((currentMatchIndex + direction + matchingMessageIds.length) % matchingMessageIds.length);
  };
  const closePreview = () => { previewController.current?.abort(); setPreview(null); };
  const returnToConversationList = () => {
    returnFocusChatIdRef.current = activeChatIdRef.current;
    // Back can be used before the first snapshot or its jobs request finishes,
    // including while the URL still points to the directory.
    chatSelectionRequestRef.current += 1;
    routeRequestRef.current += 1;
    routeMetadataControllerRef.current?.abort();
    routeLoadHandoffRef.current = null;
    messageSnapshotVersionRef.current += 1;
    messageProgressRequestRef.current += 1;
    analysisProgressControllerRef.current?.abort();
    analysisProgressControllerRef.current = null;
    analysisProgressChatIdRef.current = null;
    activeChatIdRef.current = null;
    setActiveChat(null);
    setMobileChatSelected(false);
    setMessages([]);
    setMessagesLoadedForChatId(null);
    setLoadingMessages(false);
    setMessageError('');
    setAnalysisProgress(null);
    setAnalysisProgressError(null);
    setDetailsModal(null);
    setSearchMessages(false);
    setMessageQuery('');
    navigate(isUnknownSection ? '/unknown' : '/chats');
  };
  const busy = sending || uploading || mutatingConversation || addingUnknown;
  const participantName = isUnknownSender ? `Unknown sender - ID: ${activeChat?.participant_id}`
    : activeChat?.participant_name || activeChat?.participant_username || `User ${activeChat?.participant_id ?? ''}`;

  return <div className={`messaging-page chat-workspace${isUnknownSection ? ' unknown-workspace' : ''}${activeChat ? ' is-conversation-open' : ''}`}>
    {!activeChat && messageError && <div className="mx-3 mb-3"><ErrorState compact message={messageError} onRetry={() => void openRouteChat()} isRetrying={loadingMessages} /></div>}
    <div className="messaging-panel chat-workspace-body">
      <div ref={conversationDirectoryRef} className={`chat-list-pane${mobileChatSelected ? ' is-mobile-hidden' : ''}`}>
        <SectionHeader icon={isUnknownSection ? Eye : MessageCircle} title={isUnknownSection ? 'Unknown Senders' : 'Chats'}
          subtitle={isUnknownSection ? 'Senders outside your contacts' : 'Your secure conversations'}
          count={loadingChats || chatListError ? null : sectionChats.length}
          actions={<button type="button" className="messaging-icon-button" aria-label="Refresh conversations" disabled={loadingChats || busy} onClick={() => void refreshChats()}><RefreshCw className={loadingChats ? 'animate-spin motion-reduce:animate-none' : ''} /></button>} />
        <ChatList chats={sectionChats} unknownCategory={isUnknownSection} activeChatId={activeChat?.chat_id}
          onSelectChat={(chat) => void openChat(chat, true)} onClearChat={(chat) => askConversationAction('clear', chat)}
          onDeleteChat={(chat) => askConversationAction('remove', chat)} onInspect={(chat) => void inspectIncoming(chat)}
          onNewChat={() => navigate('/contacts')} busy={busy} loading={loadingChats} error={chatListError} onRetry={() => void refreshChats()} />
      </div>
      <div className={`chat-window-pane${!mobileChatSelected ? ' is-mobile-hidden' : ''}`}>
        {activeChat ? <>
          <WaveBackground className="chat-conversation-wave" />
          <header className="chat-window-header">
            <button type="button" className="messaging-neon-button chat-back-to-list" aria-label={isUnknownSection ? 'Back to unknown senders' : 'Back to chats'} onClick={returnToConversationList}><ArrowLeft aria-hidden="true" /><span>{isUnknownSection ? 'Back to Unknown' : 'Back to Chats'}</span></button>
            <Avatar className="messaging-avatar" name={isUnknownSender ? 'Unknown Sender' : participantName} id={String(activeChat.participant_id)} />
            <div className="chat-window-identity"><h2 ref={conversationHeadingRef} className="chat-conversation-heading" tabIndex={-1} title={participantName}>{participantName}</h2><p>{activeChat.participant_active === false ? 'This account was deleted' : <>ID: {activeChat.participant_id}{!isUnknownSender && activeChat.participant_username ? ` · @${activeChat.participant_username}` : ''} · {isUnknownSender ? 'Unknown sender' : 'Saved contact'}</>}</p></div>
            <div className="chat-window-actions">
              <button type="button" className="messaging-icon-button" aria-label="Search messages" title="Search messages" aria-expanded={searchMessages} onClick={() => setSearchMessages((value) => !value)}><Search /></button>
              <ActionMenu label="Active conversation actions" disabled={busy} items={[
                ...(isUnknownSender && activeChat.participant_active !== false && activeChat.participant_id !== undefined ? [{ label: 'Add to contacts', icon: UserPlus, onSelect: () => void handleAddUnknownToContacts() }] : []),
                { label: 'Clear my history', icon: Eraser, danger: true, onSelect: () => askConversationAction('clear', activeChat) },
                { label: 'Remove conversation', icon: Trash2, danger: true, onSelect: () => askConversationAction('remove', activeChat) },
              ]} />
            </div>
          </header>
          {searchMessages && <div className="chat-search-bar" role="search" aria-label="Search this conversation">
            <Search aria-hidden="true" /><input ref={searchInputRef} className="messaging-control chat-search-input" type="search" aria-label="Search message text or filenames" placeholder="Search messages or filenames..." value={messageQuery}
              onChange={(event) => { setMessageQuery(event.target.value); setMessageMatchIndex(0); }} onKeyDown={(event) => {
                if (event.key === 'Enter') { event.preventDefault(); moveMessageMatch(event.shiftKey ? -1 : 1); }
                if (event.key === 'Escape') { setSearchMessages(false); setMessageQuery(''); }
              }} />
            <span className="chat-search-count" role="status">{messageQuery.trim() ? matchingMessageIds.length ? `${currentMatchIndex + 1} of ${matchingMessageIds.length}` : 'No matches' : 'Search'}</span>
            <button type="button" className="messaging-icon-button" aria-label="Previous matching message" disabled={!matchingMessageIds.length} onClick={() => moveMessageMatch(-1)}><ChevronUp /></button>
            <button type="button" className="messaging-icon-button" aria-label="Next matching message" disabled={!matchingMessageIds.length} onClick={() => moveMessageMatch(1)}><ChevronDown /></button>
            <button type="button" className="messaging-icon-button" aria-label="Close message search" onClick={() => { setSearchMessages(false); setMessageQuery(''); }}><X /></button>
          </div>}
          <div className="flex min-h-0 min-w-0 flex-1 flex-col">
            <div ref={messagesContainerRef} onScroll={handleMessagesScroll} className={`chat-message-scroll${hasRunningAnalysis ? ' has-running-analysis' : ''}${hasLoadingTail ? ' has-loading-tail' : ''}`}>
              <div ref={messagesContentRef} className={`chat-timeline${hasLoadingTail ? ' has-loading-tail' : ''}`}>
                {!activeMessagesReady ? messageError && !loadingMessages ? <ErrorState message={messageError} onRetry={() => loadMessages(activeChat.chat_id)} isRetrying={loadingMessages} />
                  : <div className="chat-loading" role="status"><RefreshCw className="animate-spin motion-reduce:animate-none" />Loading messages...</div>
                  : <>
                    {messageError && <ErrorState compact message={messageError} onRetry={() => loadMessages(activeChat.chat_id)} isRetrying={loadingMessages} />}
                    {!visibleMessages.length ? <EmptyState icon={<MessageCircle className="w-10 h-10" />} title="Start a conversation" description="Send a message to begin chatting." />
                      : visibleMessages.map((message) => {
                        const isOwn = message.sender_id === user?.user_id || Boolean(message.is_own);
                        const senderStatus = message.sender_status ?? 'saved_contact';
                        const isUnknown = senderStatus === 'unknown_sender' && !isOwn;
                        const analysisJob = analysisJobsByMessageId.get(message.message_id);
                        return <div key={message.message_id} data-message-id={message.message_id}
                          className={searchMessages && matchingMessageSet.has(message.message_id) ? `chat-message-match${currentMatchId === message.message_id ? ' is-current' : ''}` : undefined}>
                          <MessageBubble message={message} isOwn={isOwn} isUnknownSender={isUnknown} analysisJob={analysisJob}
                            retryingAnalysis={refreshingAnalysisMessageId === message.message_id}
                            onRetryAnalysis={isUnknown ? () => void refreshAnalysisDetails(message.chat_id, message.message_id) : undefined}
                            onShowAnalysisDetails={(analysis) => { if (analysis) setDetailsModal({ chatId: message.chat_id, messageId: message.message_id, analysis, senderId: message.sender_id, senderStatus, content: message.content || message.message_text, refreshing: false, refreshError: null }); }} />
                        </div>;
                      })}
                  </>}
                {analysisProgressError?.chatId === activeChat?.chat_id && <section role="alert" className="chat-status-error">
                  <p>{analysisProgressError.message} The last confirmed analysis state is shown while the connection is retried.</p>
                  <button type="button" className="messaging-neon-button" onClick={() => void loadMessages(activeChat.chat_id)} disabled={loadingMessages}><RefreshCw aria-hidden="true" className={loadingMessages ? 'animate-spin motion-reduce:animate-none' : ''} />Retry status check</button>
                </section>}
              </div>
            </div>
            {showLatestMessagesButton && <div className="chat-latest-bar flex shrink-0 justify-center border-t">
              <button type="button" className="messaging-neon-button" aria-label="Jump to latest messages" onClick={() => scrollToLatestMessages(window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth')}><ArrowDown />Latest messages</button>
            </div>}
          </div>
          <Composer key={`${user?.user_id}:${activeChat.chat_id}`} onSend={handleSendMessage} onAttach={handleAttach}
            disabled={!activeMessagesReady || activeChat.participant_active === false || mutatingConversation}
            disabledPlaceholder={!activeMessagesReady ? 'Loading messages…' : undefined}
            uploading={uploading} sending={sending} attachmentName={uploadName} />
        </> : <div className="chat-empty-panel"><WaveBackground /><EmptyState icon={isUnknownSection ? <Eye className="w-16 h-16" /> : <MessageCircle className="w-16 h-16" />} title="Select a conversation"
          description={isUnknownSection ? 'Choose an unknown sender to review received messages and saved security results.' : 'Choose a chat from the list, or add a contact to start a new conversation.'}
          action={<button type="button" className="messaging-neon-button" onClick={() => navigate('/contacts')}><UserPlus />Go to Contacts</button>} /></div>}
      </div>
    </div>
    <Modal open={Boolean(conversationAction)} onClose={() => { if (!conversationMutation.current) setConversationAction(null); }} size="sm"
      title={conversationAction?.type === 'clear' ? 'Clear my history' : 'Remove conversation'}
      footer={<div className="flex justify-end gap-2"><Button variant="secondary" disabled={mutatingConversation} onClick={() => setConversationAction(null)}>Cancel</Button>
        <Button variant="danger" loading={mutatingConversation} onClick={() => void confirmConversationAction()}>{conversationAction?.type === 'clear' ? 'Clear my history' : 'Remove conversation'}</Button></div>}>
      <p className="chat-confirm-copy">{conversationAction?.type === 'clear' ? 'Clear the messages currently visible in your copy of this conversation?' : 'Remove this conversation and its current history from your list?'} The other participant keeps their copy, and your saved security reports remain available.</p>
      {conversationActionError && <p className="composer-error" role="alert">{conversationActionError}</p>}
    </Modal>
    <Modal open={Boolean(preview)} onClose={closePreview} title="Received item" size="lg"
      footer={<div className="flex justify-end gap-2"><Button variant="secondary" onClick={closePreview}>Close</Button><Button onClick={() => { if (preview) { const chat = preview.chat; closePreview(); void openChat(chat, true); } }}>Open conversation</Button></div>}>
      <div className="chat-preview-content">
        <p className="chat-preview-meta">Unknown sender - ID: {preview?.chat.participant_id}{preview?.message && ` - ${messagingTimestamp(preview.message.sent_at || preview.message.timestamp, true)}`}</p>
        {preview?.loading ? <p role="status">Loading received item...</p> : preview?.error ? <ErrorState message={preview.error} onRetry={() => preview && void inspectIncoming(preview.chat)} />
          : preview?.message && <MessageBubble message={preview.message} isOwn={false} isUnknownSender={true} onShowAnalysisDetails={(analysis) => {
            if (!analysis || !preview.message) return;
            const message = preview.message; closePreview();
            setDetailsModal({ chatId: message.chat_id, messageId: message.message_id, analysis, senderId: message.sender_id, senderStatus: message.sender_status, content: message.content || message.message_text, refreshing: false });
          }} />}
      </div>
    </Modal>
    <AnalysisDetailsModal open={Boolean(detailsModal)} onClose={() => setDetailsModal(null)} analysis={detailsModal?.analysis || null}
      senderId={detailsModal?.senderId === undefined ? undefined : String(detailsModal.senderId)} senderStatus={detailsModal?.senderStatus} contentAnalyzed={detailsModal?.content}
      refreshing={detailsModal?.refreshing ?? false} refreshError={detailsModal?.refreshError} onRefresh={() => { if (detailsModal) void refreshAnalysisDetails(detailsModal.chatId, detailsModal.messageId); }} />
  </div>;
}
