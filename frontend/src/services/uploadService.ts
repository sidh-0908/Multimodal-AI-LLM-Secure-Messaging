import { apiRequest } from './api';

export interface UploadResponse {
  message: string;
  filename: string;
  stored_filename: string;
}

export const uploadService = {
  async uploadFile(
    file: File
  ): Promise<UploadResponse> {
    const formData = new FormData();

    formData.append(
      'file',
      file
    );

    return apiRequest<UploadResponse>(
      '/upload',
      {
        method: 'POST',
        body: formData,
      }
    );
  },
};
