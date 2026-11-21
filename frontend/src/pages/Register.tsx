import { useRef, useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  ShieldCheck,
  User,
  Lock,
  UserPlus,
} from 'lucide-react';

import Button from '@/components/ui/Button';
import Input from '@/components/ui/Input';

import { useToast } from '@/context/ToastContext';
import { authService } from '@/services';
import { ApiError } from '@/services/api';

export default function Register() {
  const navigate = useNavigate();
  const { addToast } = useToast();

  const [name, setName] =
    useState('');

  const [username, setUsername] =
    useState('');

  const [password, setPassword] =
    useState('');

  const [confirmPassword, setConfirmPassword] =
    useState('');

  const [loading, setLoading] =
    useState(false);

  const [errors, setErrors] =
    useState<Record<string, string>>({});
  const submitting = useRef(false);

  /*
   * ------------------------------------------------------------
   * Validation
   * ------------------------------------------------------------
   */
  const validate = (): boolean => {
    const validationErrors: Record<
      string,
      string
    > = {};

    const trimmedName =
      name.trim();

    const trimmedUsername =
      username.trim();

    if (!trimmedName) {
      validationErrors.name =
        'Name is required';
    } else if (
      trimmedName.length < 2
    ) {
      validationErrors.name =
        'Name must be at least 2 characters';
    }

    if (!trimmedUsername) {
      validationErrors.username =
        'Username is required';
    } else if (
      trimmedUsername.length < 3
    ) {
      validationErrors.username =
        'Username must be at least 3 characters';
    }

    if (!password) {
      validationErrors.password =
        'Password is required';
    } else if (
      Array.from(password).length < 8
    ) {
      validationErrors.password =
        'Password must be at least 8 characters';
    } else if (/[\uD800-\uDFFF]/u.test(password)) {
      validationErrors.password =
        'Password must be valid UTF-8 text';
    } else if (new TextEncoder().encode(password).length > 72) {
      validationErrors.password =
        'Password must be at most 72 UTF-8 bytes';
    }

    if (
      !confirmPassword
    ) {
      validationErrors.confirmPassword =
        'Please confirm your password';
    } else if (
      password !==
      confirmPassword
    ) {
      validationErrors.confirmPassword =
        'Passwords do not match';
    }

    setErrors(
      validationErrors
    );

    return (
      Object.keys(
        validationErrors
      ).length === 0
    );
  };

  /*
   * ------------------------------------------------------------
   * Registration
   * ------------------------------------------------------------
   *
   * Backend contract:
   *
   * {
   *   name: string,
   *   username: string,
   *   password: string
   * }
   *
   * We intentionally do not send an email because the current
   * backend/database contract does not use one.
   */
  const handleSubmit = async (
    event: React.FormEvent
  ) => {
    event.preventDefault();

    if (submitting.current) return;

    if (!validate()) {
      return;
    }

    submitting.current = true;
    setLoading(true);
    setErrors({});

    try {
      await authService.register({
        name: name.trim(),
        username:
          username.trim(),
        password,
      });

      addToast(
        'success',
        'Registration successful. You can now log in.'
      );

      navigate('/login', {
        replace: true,
      });
    } catch (err) {
      if (
        err instanceof ApiError
      ) {
        setErrors({
          form: err.message,
        });

        addToast(
          'error',
          `Registration failed: ${err.message}`
        );
      } else if (
        err instanceof Error
      ) {
        setErrors({
          form: err.message,
        });

        addToast(
          'error',
          err.message
        );
      } else {
        setErrors({
          form:
            'Unable to connect to the server. Please make sure the backend is running.',
        });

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
    <div className="min-h-screen bg-slate-950 flex items-center justify-center px-4 py-8">
      {/* Background decoration */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-teal-600/5 rounded-full blur-3xl" />

        <div className="absolute bottom-1/4 right-1/4 w-96 h-96 bg-blue-600/5 rounded-full blur-3xl" />
      </div>

      <div className="relative w-full max-w-md">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-teal-600/15 border border-teal-500/20 mb-4">
            <ShieldCheck className="w-8 h-8 text-teal-400" />
          </div>

          <h1 className="text-2xl font-bold text-slate-100">
            SecureChat AI
          </h1>

          <p className="text-sm text-slate-400 mt-1">
            Create your secure messaging account
          </p>
        </div>

        {/* Registration card */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-6 shadow-2xl backdrop-blur-md">
          <h2 className="text-lg font-semibold text-slate-100 mb-1">
            Create Account
          </h2>

          <p className="text-sm text-slate-500 mb-6">
            Create an account to get started
          </p>

          <form
            onSubmit={handleSubmit}
            className="space-y-4"
          >
            {/* Name */}
            <Input
              label="Name"
              value={name}
              onChange={(event) =>
                setName(
                  event.target.value
                )
              }
              placeholder="Enter your name"
              icon={
                <User className="w-4 h-4" />
              }
              error={errors.name}
              autoComplete="name"
              autoFocus
              disabled={loading}
            />

            {/* Username */}
            <Input
              label="Username"
              value={username}
              onChange={(event) =>
                setUsername(
                  event.target.value
                )
              }
              placeholder="Choose a username"
              icon={
                <User className="w-4 h-4" />
              }
              error={errors.username}
              autoComplete="username"
              disabled={loading}
            />

            {/* Password */}
            <Input
              label="Password"
              type="password"
              value={password}
              onChange={(event) =>
                setPassword(
                  event.target.value
                )
              }
              placeholder="Create a password"
              icon={
                <Lock className="w-4 h-4" />
              }
              showPasswordToggle
              error={errors.password}
              autoComplete="new-password"
              disabled={loading}
            />

            {/* Confirm password */}
            <Input
              label="Confirm Password"
              type="password"
              value={confirmPassword}
              onChange={(event) =>
                setConfirmPassword(
                  event.target.value
                )
              }
              placeholder="Re-enter your password"
              icon={
                <Lock className="w-4 h-4" />
              }
              showPasswordToggle
              error={
                errors.confirmPassword
              }
              autoComplete="new-password"
              disabled={loading}
            />

            {/* Server/form error */}
            {errors.form && (
              <div className="bg-red-500/10 border border-red-500/20 rounded-lg p-3 text-sm text-red-400">
                {errors.form}
              </div>
            )}

            {/* Submit */}
            <Button
              type="submit"
              loading={loading}
              className="w-full"
              size="lg"
              icon={
                !loading ? (
                  <UserPlus className="w-4 h-4" />
                ) : undefined
              }
            >
              {!loading
                ? 'Create Account'
                : 'Creating account...'}
            </Button>
          </form>

          {/* Login link */}
          <div className="mt-6 text-center">
            <p className="text-sm text-slate-400">
              Already have an account?{' '}

              <Link
                to="/login"
                className="text-teal-400 hover:text-teal-300 font-medium transition-colors"
              >
                Sign in
              </Link>
            </p>
          </div>
        </div>

        {/* Privacy statement */}
        <p className="text-center text-xs text-slate-600 mt-6 max-w-sm mx-auto">
          Your messages are protected with local
          AI-based security analysis using
          open-source models.
        </p>
      </div>
    </div>
  );
}
