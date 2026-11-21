import {
  createContext,
  useContext,
  useState,
  useCallback,
  type ReactNode,
} from 'react';

import type { ToastMessage } from '@/types';

/* ============================================================
   CONTEXT TYPE
   ============================================================ */

interface ToastContextValue {
  toasts: ToastMessage[];

  addToast: (
    type: ToastMessage['type'],
    message: string,
    duration?: number
  ) => void;

  removeToast: (
    id: string
  ) => void;
}

const ToastContext =
  createContext<
    ToastContextValue | undefined
  >(undefined);

/* ============================================================
   TOAST PROVIDER
   ============================================================ */

export function ToastProvider({
  children,
}: {
  children: ReactNode;
}) {
  const [toasts, setToasts] =
    useState<ToastMessage[]>([]);

  /* ==========================================================
     REMOVE TOAST
     ========================================================== */

  const removeToast =
    useCallback(
      (id: string) => {
        setToasts(
          (previous) =>
            previous.filter(
              (toast) =>
                toast.id !== id
            )
        );
      },
      []
    );

  /* ==========================================================
     ADD TOAST
     ========================================================== */

  const addToast =
    useCallback(
      (
        type: ToastMessage['type'],
        message: string,
        duration = 4000
      ) => {
        const id =
          `${Date.now()}-${Math.random()
            .toString(36)
            .slice(2)}`;

        const toast: ToastMessage = {
          id,
          type,
          message,
          duration,
        };

        setToasts(
          (previous) => [
            ...previous,
            toast,
          ]
        );

        if (duration > 0) {
          window.setTimeout(
            () => {
              removeToast(id);
            },
            duration
          );
        }
      },
      [removeToast]
    );

  return (
    <ToastContext.Provider
      value={{
        toasts,
        addToast,
        removeToast,
      }}
    >
      {children}
    </ToastContext.Provider>
  );
}

/* ============================================================
   USE TOAST
   ============================================================ */

export function useToast() {
  const context =
    useContext(ToastContext);

  if (!context) {
    throw new Error(
      'useToast must be used within ToastProvider'
    );
  }

  return context;
}