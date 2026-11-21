import type { ReactNode } from 'react';

interface CardProps {
  children: ReactNode;
  className?: string;
  onClick?: () => void;
  hover?: boolean;
}

export default function Card({ children, className = '', onClick, hover = false }: CardProps) {
  return (
    <div
      onClick={onClick}
      className={`bg-slate-800/40 border border-slate-700/50 rounded-xl ${hover ? 'transition-all duration-200 hover:border-slate-600/60 hover:bg-slate-800/60 cursor-pointer' : ''} ${className}`}
    >
      {children}
    </div>
  );
}
