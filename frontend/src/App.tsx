import { lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from '@/context/AuthContext';
import { ToastProvider } from '@/context/ToastContext';
import { SettingsProvider } from '@/context/SettingsContext';

import ErrorBoundary from '@/components/ui/ErrorBoundary';
import ToastContainer from '@/components/ui/ToastContainer';
import SecurityReportNotifications from '@/components/SecurityReportNotifications';
import SectionDataSync from '@/components/SectionDataSync';
import ProtectedRoute from '@/components/layout/ProtectedRoute';
import MainLayout from '@/components/layout/MainLayout';

import Login from '@/pages/Login';
import Register from '@/pages/Register';
import Chats from '@/pages/Chats';
const Contacts = lazy(() => import('@/pages/Contacts'));
const SecurityCenter = lazy(() => import('@/pages/SecurityCenter'));
const Reports = lazy(() => import('@/pages/Reports'));
const Settings = lazy(() => import('@/pages/Settings'));

function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <SettingsProvider>
          <ToastProvider>
            <BrowserRouter>
              <SectionDataSync />
              <SecurityReportNotifications />
              <Routes>
                {/* Public routes */}
                <Route
                  path="/login"
                  element={<Login />}
                />

                <Route
                  path="/register"
                  element={<Register />}
                />

                {/* Protected application routes */}
                <Route
                  path="/*"
                  element={
                    <ProtectedRoute>
                      <MainLayout>
                        <Suspense fallback={<div className="flex h-full items-center justify-center text-slate-400" role="status">Loading page...</div>}>
                        <Routes>
                          {/* Chats */}
                          <Route
                            path="/chats"
                            element={<Chats />}
                          />

                          <Route
                            path="/chats/:chatId"
                            element={<Chats />}
                          />

                          <Route
                            path="/unknown"
                            element={<Chats />}
                          />

                          <Route
                            path="/unknown/:chatId"
                            element={<Chats />}
                          />

                          {/* Contacts */}
                          <Route
                            path="/contacts"
                            element={<Contacts />}
                          />

                          {/* Security */}
                          <Route
                            path="/security"
                            element={<SecurityCenter />}
                          />

                          {/* Reports */}
                          <Route
                            path="/reports"
                            element={<Reports />}
                          />

                          <Route
                            path="/reports/:reportId"
                            element={<Reports />}
                          />

                          {/* Settings */}
                          <Route
                            path="/settings"
                            element={<Settings />}
                          />

                          {/* Unknown protected route */}
                          <Route
                            path="*"
                            element={
                              <Navigate
                                to="/chats"
                                replace
                              />
                            }
                          />
                        </Routes>
                        </Suspense>
                      </MainLayout>
                    </ProtectedRoute>
                  }
                />
              </Routes>

              <ToastContainer />
            </BrowserRouter>
          </ToastProvider>
        </SettingsProvider>
      </AuthProvider>
    </ErrorBoundary>
  );
}

export default App;
