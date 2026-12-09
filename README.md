# Talent Scout Kenya

Multi-user web platform & installable PWA connected to Supabase PostgreSQL, Auth, Storage, and Row Level Security.

## Setup
1. Run `supabase_schema.sql` in your Supabase SQL Editor.
2. Upload `index.html` to GitHub Pages (root of `main` branch).
3. Promote your first Super Admin user in Supabase SQL Editor:
   `update public.profiles set role = 'super_admin', status = 'verified' where email = 'your-email@example.com';`
