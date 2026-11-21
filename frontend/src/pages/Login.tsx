import { useRef, useState } from 'react';
import {
  useNavigate,
  Link,
} from 'react-router-dom';

import {
  ShieldCheck,
  User,
  Lock,
  ArrowRight,
} from 'lucide-react';

import Button from '@/components/ui/Button';
import Input from '@/components/ui/Input';

import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/context/ToastContext';

import { authService } from '@/services';
import { ApiError } from '@/services/api';

import type { User as UserType } from '@/types';

export default function Login() {
  const navigate = useNavigate();

  const { login } = useAuth();
  const { addToast } = useToast();

  const [username, setUsername] =
    useState('');

  const [password, setPassword] =
    useState('');

  const [loading, setLoading] =
    useState(false);

  const [error, setError] =
    useState('');
  const submitting = useRef(false);

  /*
   * ------------------------------------------------------------
   * Login
   * ------------------------------------------------------------
   */
  const handleSubmit = async (
    event: React.FormEvent
  ) => {
    event.preventDefault();

    if (submitting.current) return;

    const trimmedUsername =
      username.trim();

    if (
      !trimmedUsername ||
      !password
    ) {
      setError(
        'Please enter both username and password.'
      );
      return;
    }

    submitting.current = true;
    setLoading(true);
    setError('');

    try {
      const response =
        await authService.login({
          username:
            trimmedUsername,
          password,
        });

      /*
       * ----------------------------------------------------------
       * Validate the backend user ID
       * ----------------------------------------------------------
       *
       * The backend must return a real numeric user_id.
       *
       * We intentionally do NOT use the username as a fallback.
       *
       * Store the value in a local constant first so TypeScript
       * can correctly narrow the optional response.user_id field.
       */
      const accessToken = response.access_token;

      if (!accessToken) {
        throw new Error(
          'The server did not return an access token.'
        );
      }

      const userId =
        response.user_id;

      if (
        userId === undefined ||
        !Number.isInteger(userId) ||
        userId <= 0
      ) {
        throw new Error(
          'The server returned an invalid user ID. Please check the backend login response.'
        );
      }

      /*
       * ----------------------------------------------------------
       * Build authenticated user
       * ----------------------------------------------------------
       */
      const authenticatedUser:
        UserType = {
        user_id:
          userId,

        username:
          response.username ||
          trimmedUsername,

        name:
          response.name,

        email:
          response.email,
      };

      /*
       * ----------------------------------------------------------
       * Store authentication state
       * ----------------------------------------------------------
       */
      login(
        authenticatedUser,
        accessToken
      );

      /*
       * ----------------------------------------------------------
       * Success
       * ----------------------------------------------------------
       */
      addToast(
        'success',
        'Login successful'
      );

      navigate('/chats', {
        replace: true,
      });
    } catch (err) {
      /*
       * ----------------------------------------------------------
       * API error
       * ----------------------------------------------------------
       */
      if (err instanceof ApiError) {
        setError(
          err.message
        );

        addToast(
          'error',
          `Login failed: ${err.message}`
        );
      }

      /*
       * ----------------------------------------------------------
       * Normal JavaScript error
       * ----------------------------------------------------------
       */
      else if (
        err instanceof Error
      ) {
        setError(
          err.message
        );

        addToast(
          'error',
          err.message
        );
      }

      /*
       * ----------------------------------------------------------
       * Unknown error
       * ----------------------------------------------------------
       */
      else {
        setError(
          'Unable to connect to the server. Please make sure the backend is running.'
        );

        addToast(
          'error',
          'Backend unavailable'
        );
      }
    } finally {
      submitting.current = false;
      setLoading(false);
    }
  };

  /*
   * ------------------------------------------------------------
   * Render
   * ------------------------------------------------------------
   */
  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center px-4">

      {/* ========================================================
          BACKGROUND DECORATION
          ======================================================== */}

      <div className="absolute inset-0 overflow-hidden pointer-events-none">

        <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-teal-600/5 rounded-full blur-3xl" />

        <div className="absolute bottom-1/4 right-1/4 w-96 h-96 bg-blue-600/5 rounded-full blur-3xl" />

      </div>

      {/* ========================================================
          LOGIN CONTAINER
          ======================================================== */}

      <div className="relative w-full max-w-md">

        {/* ======================================================
            LOGO
            ====================================================== */}

        <div className="text-center mb-8">

          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-teal-600/15 border border-teal-500/20 mb-4">

            <ShieldCheck className="w-8 h-8 text-teal-400" />

          </div>

          <h1 className="text-2xl font-bold text-slate-100">
            SecureChat AI
          </h1>

          <p className="text-sm text-slate-400 mt-1">
            Multimodal AI-LLM Secure Messaging
          </p>

        </div>

        {/* ======================================================
            LOGIN CARD
            ====================================================== */}

        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 shadow-2xl backdrop-blur-md">

          <h2 className="text-lg font-semibold text-slate-100 mb-1">
            Welcome back
          </h2>

          <p className="text-sm text-slate-500 mb-6">
            Sign in to your secure messaging account
          </p>

          {/* ====================================================
              LOGIN FORM
              ==================================================== */}

          <form
            onSubmit={
              handleSubmit
            }
            className="space-y-4"
          >

            {/* ==================================================
                USERNAME
                ================================================== */}

            <Input
              label="Username"
              value={username}
              onChange={(event) =>
                setUsername(
                  event.target.value
                )
              }
              placeholder="Enter your username"
              icon={
                <User className="w-4 h-4" />
              }
              autoComplete="username"
              autoFocus
              disabled={loading}
            />

            {/* ==================================================
                PASSWORD
                ================================================== */}

            <Input
              label="Password"
              type="password"
              value={password}
              onChange={(event) =>
                setPassword(
                  event.target.value
                )
              }
              placeholder="Enter your password"
              icon={
                <Lock className="w-4 h-4" />
              }
              showPasswordToggle
              autoComplete="current-password"
              disabled={loading}
            />

            {/* ==================================================
                ERROR MESSAGE
                ================================================== */}

            {error && (
              <div className="bg-red-500/10 border border-red-500/20 rounded-lg p-3 text-sm text-red-400">
                {error}
              </div>
            )}

            {/* ==================================================
                SUBMIT BUTTON
                ================================================== */}

            <Button
              type="submit"
              loading={loading}
              className="w-full"
              size="lg"
            >

              {!loading && (
                <>
                  <span>
                    Sign In
                  </span>

                  <ArrowRight className="w-4 h-4" />
                </>
              )}

              {loading && (
                <span>
                  Signing in...
                </span>
              )}

            </Button>

          </form>

          {/* ====================================================
              REGISTER LINK
              ==================================================== */}

          <div className="mt-6 text-center">

            <p className="text-sm text-slate-400">
              Don't have an account?{' '}

              <Link
                to="/register"
                className="text-teal-400 hover:text-teal-300 font-medium transition-colors"
              >
                Register here
              </Link>

            </p>

          </div>

        </div>

        {/* ======================================================
            PRIVACY STATEMENT
            ====================================================== */}

        <p className="text-center text-xs text-slate-600 mt-6 max-w-sm mx-auto">
          Your messages are protected with local
          AI-based security analysis. Security
          analysis runs on open-source models —
          no cloud AI involved.
        </p>

      </div>

    </div>
  );
}
