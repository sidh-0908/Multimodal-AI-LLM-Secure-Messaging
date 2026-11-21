import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Menu, ShieldPlus } from 'lucide-react';
import Sidebar from './Sidebar';
import { ChatUnreadProvider } from '@/context/ChatUnreadContext';

export default function MainLayout({ children }: { children: ReactNode }) {
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [desktop, setDesktop] = useState(() => window.matchMedia('(min-width: 1024px)').matches);
  const drawerRef = useRef<HTMLDivElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const drawerOpen = mobileSidebarOpen && !desktop;
  const sidebarVisible = desktop || drawerOpen;

  useEffect(() => {
    const media = window.matchMedia('(min-width: 1024px)');
    const update = () => { setDesktop(media.matches); if (media.matches) setMobileSidebarOpen(false); };
    media.addEventListener('change', update);
    const visibility = () => { document.documentElement.dataset.pageHidden = String(document.visibilityState !== 'visible'); };
    visibility();
    document.addEventListener('visibilitychange', visibility);
    return () => { media.removeEventListener('change', update); document.removeEventListener('visibilitychange', visibility); delete document.documentElement.dataset.pageHidden; };
  }, []);

  useEffect(() => {
    if (!drawerOpen) return;
    const previousFocus = menuButton.current ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    const previousOverflow = document.body.style.overflow;
    let focusFrame = window.requestAnimationFrame(() => {
      const closeButton = drawerRef.current?.querySelector<HTMLButtonElement>('[aria-label="Close navigation"]');
      closeButton?.focus({ preventScroll: true });
      // A motion preference change can leave visibility pending until the next frame.
      if (closeButton && document.activeElement !== closeButton) {
        focusFrame = window.requestAnimationFrame(() => closeButton.focus({ preventScroll: true }));
      }
    });
    const keydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.preventDefault(); setMobileSidebarOpen(false); return; }
      if (event.key !== 'Tab' || !drawerRef.current) return;
      const activeMenu = document.querySelector<HTMLElement>('.messaging-action-menu.is-open');
      if (activeMenu) return;
      const focusable = Array.from(drawerRef.current.querySelectorAll<HTMLElement>('a[href],button:not(:disabled),[tabindex]:not([tabindex="-1"])')).filter(element => element.getClientRects().length > 0);
      if (!focusable.length) { event.preventDefault(); return; }
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', keydown);
    return () => { window.cancelAnimationFrame(focusFrame); window.removeEventListener('keydown', keydown); document.body.style.overflow = previousOverflow; if (previousFocus?.isConnected) previousFocus.focus({ preventScroll: true }); };
  }, [drawerOpen]);

  return <ChatUnreadProvider><div className="securechat-main-layout">
    {drawerOpen && <button type="button" tabIndex={-1} className="securechat-navigation-backdrop" aria-label="Close navigation menu" onClick={() => setMobileSidebarOpen(false)} />}
    <div ref={drawerRef} className={`securechat-sidebar-shell${drawerOpen ? ' is-open' : ''}`} aria-hidden={!sidebarVisible} role={drawerOpen ? 'dialog' : undefined} aria-modal={drawerOpen ? true : undefined} aria-label={drawerOpen ? 'Mobile navigation' : undefined}>
      <Sidebar onNavigate={desktop ? undefined : () => setMobileSidebarOpen(false)} />
    </div>
    <div className="securechat-content-shell" aria-hidden={drawerOpen ? true : undefined}>
      <div className="sidebar-mobile-header"><button ref={menuButton} type="button" className="messaging-icon-button" aria-label="Open navigation" aria-expanded={drawerOpen} onClick={() => setMobileSidebarOpen(true)}><Menu /></button><ShieldPlus aria-hidden="true" /><span>SecureChat AI</span></div>
      <main className="securechat-page-content">{children}</main>
    </div>
  </div></ChatUnreadProvider>;
}
