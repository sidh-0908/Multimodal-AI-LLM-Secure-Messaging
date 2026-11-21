import { NavLink, useNavigate } from 'react-router-dom';
import { Eye, FileChartColumnIncreasing, LogOut, MessageSquare, Settings, ShieldPlus, Users, X } from 'lucide-react';
import Avatar from '@/components/ui/Avatar';
import { WaveBackground } from '@/components/messaging/MessagingUI';
import { useAuth } from '@/context/AuthContext';
import { useChatUnread } from '@/context/ChatUnreadContext';
import { useHealthCheck } from '@/hooks/useHealthCheck';
import '@/securechat-sidebar.css';

interface SidebarProps { onNavigate?: () => void }
const navItems = [
  { to: '/chats', label: 'Chats', icon: MessageSquare },
  { to: '/unknown', label: 'Unknown', icon: Eye },
  { to: '/contacts', label: 'Contacts', icon: Users },
  { to: '/security', label: 'Security Center', icon: ShieldPlus },
  { to: '/reports', label: 'Reports', icon: FileChartColumnIncreasing },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({ onNavigate }: SidebarProps) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const { isConnected, checking } = useHealthCheck();
  const { unreadCounts } = useChatUnread();
  const displayName = user?.name || user?.username || 'User';
  const userId = user?.user_id != null ? String(user.user_id) : '—';
  const handleLogout = () => { logout(); navigate('/login'); onNavigate?.(); };

  return <aside className="securechat-sidebar cyber-sidebar" aria-label="Main sidebar">
    <WaveBackground className="sidebar-wave" variant="cyan" />
    <div className="sidebar-brand">
      <span className="sidebar-brand-mark"><ShieldPlus aria-hidden="true" /></span>
      <div><h1>SecureChat AI</h1><p>Multimodal AI Security</p></div>
      {onNavigate && <button type="button" onClick={onNavigate} className="messaging-icon-button sidebar-close-navigation" aria-label="Close navigation"><X /></button>}
    </div>
    <div className="sidebar-profile">
      <Avatar name={displayName} id={userId} className="sidebar-profile-avatar" />
      <div className="sidebar-profile-copy"><strong title={displayName}>{displayName}</strong><span>ID: {userId}</span>{user?.username && <span className="sidebar-username" title={`@${user.username}`}>@{user.username}</span>}</div>
    </div>
    <nav aria-label="Main navigation">
      {navItems.map(({ to, label, icon: Icon }) => {
        const unread = to === '/unknown' ? unreadCounts.unknown : to === '/chats' ? unreadCounts.chats : 0;
        return <NavLink key={to} to={to} onClick={onNavigate} className={({ isActive }) => `sidebar-nav-link${isActive ? ' is-active' : ''}${unread > 0 ? ' has-unread' : ''}`}>
          <Icon className="sidebar-nav-icon" aria-hidden="true" /><span>{label}</span>
          {unread > 0 && <span className="sidebar-unread" aria-label={`${unread} unread messages`}>{unread > 99 ? '99+' : unread}</span>}
        </NavLink>;
      })}
    </nav>
    <div className="sidebar-footer">
      <div className={`sidebar-health${checking && !isConnected ? ' is-checking' : isConnected ? ' is-connected' : ' is-disconnected'}`} role="status" aria-live="polite"><span className="sidebar-health-dot" />{checking && !isConnected ? 'Checking backend…' : isConnected ? 'Backend Connected' : 'Backend Disconnected'}</div>
      <button type="button" className="sidebar-logout" onClick={handleLogout}><LogOut aria-hidden="true" /><span>Logout</span></button>
    </div>
  </aside>;
}
