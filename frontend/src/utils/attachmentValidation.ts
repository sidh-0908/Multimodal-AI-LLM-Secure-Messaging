/** Metadata checks mirror the upload API; actual content inspection stays on the server. */
export function attachmentValidationError(file: Pick<File, 'name' | 'type' | 'size'>, maxUploadBytes: number): string | null {
  if (!file.name.trim()) return 'Choose a file with a filename.';
  if (Array.from(file.name).some((character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) {
    return 'Filename contains unsupported control characters.';
  }
  const mediaType = file.type.split(';', 1)[0].trim();
  if (mediaType && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+\/[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(mediaType)) {
    return 'Attachment file type is invalid.';
  }
  if (!Number.isSafeInteger(file.size) || file.size < 0) return 'Attachment size could not be read. Choose the file again.';
  if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes <= 0) return 'The server upload limit could not be read. Try again.';
  if (file.size > maxUploadBytes) {
    const limit = maxUploadBytes >= 1024 * 1024 ? `${Number((maxUploadBytes / (1024 * 1024)).toFixed(2))} MB` : `${maxUploadBytes} bytes`;
    return `File exceeds the server's ${limit} upload limit. Choose a smaller file.`;
  }
  return null;
}
