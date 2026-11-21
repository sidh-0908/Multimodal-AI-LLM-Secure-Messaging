import { apiRequest } from './api';

import type {
  AuthResponse,
  LoginRequest,
  RegisterRequest,
} from '@/types';

export const authService = {
  async login(data: LoginRequest): Promise<AuthResponse> {
    return apiRequest<AuthResponse>('/login', {
      method: 'POST',
      body: JSON.stringify({
        username: data.username,
        password: data.password,
      }),
    });
  },

  async register(data: RegisterRequest): Promise<AuthResponse> {
    return apiRequest<AuthResponse>('/register', {
      method: 'POST',
      body: JSON.stringify({
        name: data.name ?? data.username,
        username: data.username,
        password: data.password,
      }),
    });
  },
};