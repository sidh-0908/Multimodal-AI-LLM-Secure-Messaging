import { apiRequest } from './api';

export const accountService = {
  async deleteAccount(password: string): Promise<{
    files_removal_pending?: number;
  }> {
    return apiRequest('/account', {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    });
  },
};
