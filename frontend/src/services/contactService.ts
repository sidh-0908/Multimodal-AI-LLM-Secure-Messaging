import { ApiError, apiRequest } from './api';
import { AccountReadCache } from './sharedRequest';

import type { Contact } from '@/types';

const contactReads = new AccountReadCache(30_000, 2);
const contactKey = (userId: number) => `/contacts/${Number(userId)}`;

function invalidateContacts() {
  contactReads.invalidate();
  window.dispatchEvent(new Event('securechat:contacts-changed'));
}

export const contactService = {
  invalidateContacts,
  getCachedContacts(userId: number): Contact[] | undefined {
    return contactReads.peek<Contact[]>(contactKey(userId));
  },

  /* ==========================================================
     GET CONTACTS
     ========================================================== */

  async getContacts(
    userId: number,
    options: { signal?: AbortSignal; force?: boolean } = {},
  ): Promise<Contact[]> {
    return contactReads.read(contactKey(userId), async () => {
    const response =
      await apiRequest<{
        user_id: number;

        contacts: Array<{
          user_id: number;
          name?: string | null;
          username?: string | null;
          saved_at?: string | null;
        }>;
      }>(
        `/contacts/${Number(userId)}`,
        {
          method: 'GET',
          timeoutMs: 8_000,
        }
      );

    if (!Array.isArray(response?.contacts) || response.contacts.some(contact =>
      !Number.isSafeInteger(contact?.user_id) || contact.user_id <= 0)) {
      throw new ApiError('The server returned invalid contacts. Please retry.', 200, 'invalid_response');
    }
    return response.contacts.map(
      (contact) => ({
        saved_at: contact.saved_at || undefined,
        user_id:
          Number(contact.user_id),

        name:
          contact.name ||
          contact.username ||
          '',

        username:
          contact.username || '',
      })
    );
    }, options);
  },


  /* ==========================================================
     ADD CONTACT
     ========================================================== */

  async addContact(
    userId: number,
    contactId: number
  ): Promise<unknown> {

    const numericUserId =
      Number(userId);

    const numericContactId =
      Number(contactId);

    if (
      !Number.isInteger(
        numericUserId
      )
    ) {
      throw new Error(
        'Invalid current user ID'
      );
    }

    if (
      !Number.isInteger(
        numericContactId
      )
    ) {
      throw new Error(
        'Contact ID must be a numeric user ID'
      );
    }

    const result = await apiRequest(
      '/contacts/add',
      {
        method: 'POST',

        body: JSON.stringify({
          user_id:
            numericUserId,

          contact_user_id:
            numericContactId,
        }),
      }
    );
    invalidateContacts();
    return result;
  },


  /* ==========================================================
     REMOVE CONTACT
     ========================================================== */

  async removeContact(
    userId: number,
    contactId: number
  ): Promise<unknown> {

    const numericUserId =
      Number(userId);

    const numericContactId =
      Number(contactId);

    if (
      !Number.isInteger(
        numericUserId
      )
    ) {
      throw new Error(
        'Invalid current user ID'
      );
    }

    if (
      !Number.isInteger(
        numericContactId
      )
    ) {
      throw new Error(
        'Invalid contact user ID'
      );
    }

    const result = await apiRequest(
      '/contacts/remove',
      {
        method: 'DELETE',

        body: JSON.stringify({
          user_id:
            numericUserId,

          contact_user_id:
            numericContactId,
        }),
      }
    );
    invalidateContacts();
    return result;
  },
};
