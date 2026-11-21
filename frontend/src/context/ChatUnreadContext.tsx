import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';

import { useAuth } from '@/context/AuthContext';
import { chatService } from '@/services';
import { realtimeService } from '@/services/realtimeService';

interface ChatUnreadCounts {
  chats: number;
  unknown: number;
}

interface ChatUnreadContextValue {
  unreadCounts: ChatUnreadCounts;
  refreshUnreadCounts: () => Promise<void>;
}

const EMPTY_COUNTS: ChatUnreadCounts = {
  chats: 0,
  unknown: 0,
};

const ChatUnreadContext = createContext<ChatUnreadContextValue | null>(null);

export function ChatUnreadProvider({
  children,
}: {
  children: ReactNode;
}) {
  const { user } = useAuth();
  const [unreadCounts, setUnreadCounts] = useState(EMPTY_COUNTS);
  const currentUserIdRef = useRef<number | null>(null);
  currentUserIdRef.current = user?.user_id ?? null;

  const refreshUnreadCounts = useCallback(async () => {
    if (!user) {
      setUnreadCounts(EMPTY_COUNTS);
      return;
    }

    const requestedUserId = user.user_id;
    try {
      const chats = await chatService.getChats();
      if (currentUserIdRef.current !== requestedUserId) {
        return;
      }

      setUnreadCounts(chats.reduce(
        (counts, chat) => {
          const unread = chat.unread_count ?? 0;
          if (chat.classification === 'unknown_sender') {
            counts.unknown += unread;
          } else if (chat.classification === 'saved_contact') {
            counts.chats += unread;
          }
          return counts;
        },
        { ...EMPTY_COUNTS },
      ));
    } catch (error) {
      console.error('Could not refresh unread message counts.', error);
    }
  }, [user]);

  useEffect(() => {
    if (!user) {
      setUnreadCounts(EMPTY_COUNTS);
      return undefined;
    }

    let refreshTimer: ReturnType<typeof setTimeout> | undefined;
    const scheduleRefresh = () => {
      clearTimeout(refreshTimer);
      refreshTimer = setTimeout(() => {
        if (document.visibilityState === 'visible') void refreshUnreadCounts();
      }, 35);
    };
    const unsubscribe = realtimeService.subscribe((event) => {
      if (event.type === 'ready' || event.type === 'message.created' || event.type === 'chat.changed' || event.type === 'chat.read') {
        chatService.invalidateConversations(event.chat_id, event.type !== 'chat.read');
        scheduleRefresh();
      }
    });
    const release = realtimeService.acquire(localStorage.getItem('securechat_token') ?? '');
    const refreshWhenVisible = () => {
      if (document.visibilityState === 'visible') {
        realtimeService.reconnect();
        void refreshUnreadCounts();
      }
    };
    const reconnectAfterNetworkReturn = () => {
      // A previously open TCP connection can survive the browser's offline
      // interval locally. Replace it immediately rather than wait for a ping.
      realtimeService.reconnect(true);
      refreshWhenVisible();
    };

    refreshWhenVisible();
    // Push is authoritative while connected. A bounded fallback covers older
    // servers and prolonged network outages without polling every section.
    const intervalId = window.setInterval(() => {
      if (!realtimeService.isConnected()) {
        chatService.invalidateConversations(undefined, false);
        refreshWhenVisible();
      }
    }, 30_000);
    document.addEventListener('visibilitychange', refreshWhenVisible);
    window.addEventListener('online', reconnectAfterNetworkReturn);

    return () => {
      window.clearInterval(intervalId);
      clearTimeout(refreshTimer);
      unsubscribe();
      release();
      document.removeEventListener('visibilitychange', refreshWhenVisible);
      window.removeEventListener('online', reconnectAfterNetworkReturn);
    };
  }, [user, refreshUnreadCounts]);

  const value = useMemo(
    () => ({ unreadCounts, refreshUnreadCounts }),
    [unreadCounts, refreshUnreadCounts],
  );

  return (
    <ChatUnreadContext.Provider value={value}>
      {children}
    </ChatUnreadContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useChatUnread() {
  const context = useContext(ChatUnreadContext);
  if (!context) {
    throw new Error('useChatUnread must be used within ChatUnreadProvider.');
  }
  return context;
}
