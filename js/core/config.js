// TSK Shared Core Configuration (publishable client key only — zero service_role)
export const TSK_CONFIG = Object.freeze({
  SUPABASE_URL: 'https://otckkigltoajuptzmypv.supabase.co',
  SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_HAjrmveE_6UXd2vHtyw8Uw_l0jZf6q6',
  PORTALS: Object.freeze({
    home: 'index.html',
    login: 'login.html',
    athlete: 'athlete.html',
    scout: 'scout.html',
    admin: 'admin.html'
  }),
  LIMITS: Object.freeze({
    PHOTO_MAX_BYTES: 2 * 1024 * 1024, // 2 MB (matches live athlete-photos / scout-photos)
    DOC_MAX_BYTES: 5 * 1024 * 1024,   // 5 MB (matches live verification-docs)
    PHOTO_MIMES: ['image/webp', 'image/jpeg', 'image/png'],
    DOC_MIMES: ['application/pdf', 'image/jpeg', 'image/png', 'image/webp']
  })
});
