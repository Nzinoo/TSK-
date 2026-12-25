// TSK Shared Supabase Client & Private-Safe Storage Helpers
import { TSK_CONFIG } from './config.js';

let _client = null;

export function getSupabase() {
  if (_client) return _client;
  if (!window.supabase || typeof window.supabase.createClient !== 'function') {
    throw new Error('Supabase SDK failed to load. Check your internet connection and reload.');
  }
  _client = window.supabase.createClient(
    TSK_CONFIG.SUPABASE_URL,
    TSK_CONFIG.SUPABASE_PUBLISHABLE_KEY,
    {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true
      }
    }
  );
  return _client;
}

export async function uploadPortalFile(bucket, file, userId, folderSuffix = '') {
  const sb = getSupabase();
  if (!file) throw new Error('No file selected.');
  if (!userId) throw new Error('You must be signed in to upload files.');

  const isPrivateDoc = bucket === 'verification-docs';
  const maxBytes = isPrivateDoc ? TSK_CONFIG.LIMITS.DOC_MAX_BYTES : TSK_CONFIG.LIMITS.PHOTO_MAX_BYTES;
  const allowed = isPrivateDoc ? TSK_CONFIG.LIMITS.DOC_MIMES : TSK_CONFIG.LIMITS.PHOTO_MIMES;

  if (file.size > maxBytes) {
    throw new Error(`File exceeds the ${Math.round(maxBytes / (1024 * 1024))} MB limit for ${bucket}.`);
  }
  if (!allowed.includes(file.type)) {
    throw new Error(`Unsupported file type (${file.type || 'unknown'}). Allowed: ${allowed.join(', ')}.`);
  }

  const ext = (file.name.split('.').pop() || 'bin').toLowerCase().replace(/[^a-z0-9]/g, '');
  const cleanSuffix = folderSuffix ? `${folderSuffix.replace(/[^a-zA-Z0-9_-]/g, '')}_` : '';
  const path = `${userId}/${cleanSuffix}${Date.now()}.${ext}`;

  const { error } = await sb.storage.from(bucket).upload(path, file, {
    upsert: false,
    contentType: file.type
  });
  if (error) throw error;

  if (isPrivateDoc) {
    const { data: signed, error: signErr } = await sb.storage.from(bucket).createSignedUrl(path, 300);
    if (signErr) throw signErr;
    return { path, url: signed.signedUrl, isPrivate: true };
  }
  const { data } = sb.storage.from(bucket).getPublicUrl(path);
  return { path, url: data.publicUrl, isPrivate: false };
}

export async function getPrivateSignedUrl(bucket, path, expiresInSec = 300) {
  const sb = getSupabase();
  const { data, error } = await sb.storage.from(bucket).createSignedUrl(path, expiresInSec);
  if (error) throw error;
  return data.signedUrl;
}
