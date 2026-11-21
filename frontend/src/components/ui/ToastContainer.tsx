import { useToast } from '@/context/ToastContext';
import { CheckCircle2, XCircle, Info, X } from 'lucide-react';
import WarningIcon from '@/components/ui/WarningIcon';

const config = {
  success: { icon: CheckCircle2, color: 'text-emerald-400', border: 'border-emerald-500/30', bg: 'bg-emerald-500/10' },
  error: { icon: XCircle, color: 'text-red-400', border: 'border-red-500/30', bg: 'bg-red-500/10' },
  warning: { icon: WarningIcon, color: 'text-amber-400', border: 'border-amber-500/30', bg: 'bg-amber-500/10' },
  info: { icon: Info, color: 'text-blue-400', border: 'border-blue-500/30', bg: 'bg-blue-500/10' },
};

export default function ToastContainer() {
  const { toasts, removeToast } = useToast();

  return (
    <div className="fixed top-4 right-4 z-[100] flex flex-col gap-2 w-80 max-w-[calc(100vw-2rem)]">
      {toasts.map((toast) => {
        const c = config[toast.type];
        const Icon = c.icon;
        return (
          <div
            key={toast.id}
            className={`flex items-start gap-3 ${c.bg} ${c.border} border rounded-lg px-4 py-3 shadow-lg backdrop-blur-md animate-slideInRight`}
          >
            <Icon aria-hidden="true" className={`w-5 h-5 ${c.color} shrink-0 mt-0.5`} />
            <p className="text-sm text-slate-200 flex-1">{toast.message}</p>
            <button type="button" aria-label="Dismiss notification" onClick={() => removeToast(toast.id)} className="text-slate-500 hover:text-slate-300 shrink-0">
              <X aria-hidden="true" className="w-4 h-4" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
