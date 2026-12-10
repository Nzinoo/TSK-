-- =============================================================================
-- TALENT SCOUT KENYA (TSK) — PRODUCTION POSTGRESQL HARDENING MIGRATION
-- Target: Supabase PostgreSQL 15+ (Idempotent, Non-Destructive)
-- Preserves all existing tables, enums, and records.
-- =============================================================================

begin;

-- -----------------------------------------------------------------------------
-- 1. EXTENSIONS & ENUMS (Safe, Idempotent)
-- -----------------------------------------------------------------------------
create extension if not exists "pgcrypto";

do $$ begin
  create type public.user_role as enum ('super_admin', 'admin', 'scout', 'athlete', 'coach');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.account_status as enum ('pending_email', 'pending_approval', 'verified', 'suspended', 'rejected');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.visibility_level as enum ('public', 'verified_scouts_only', 'private');
exception when duplicate_object then null; end $$;

-- -----------------------------------------------------------------------------
-- 2. PRESERVE & HARDEN EXISTING TABLES (Non-destructive ALTERs)
-- -----------------------------------------------------------------------------

-- 2A. PROFILES
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role public.user_role not null default 'athlete',
  full_name text not null,
  email text unique not null,
  phone text,
  county text,
  town text,
  avatar_url text,
  status public.account_status not null default 'pending_email',
  visibility public.visibility_level not null default 'verified_scouts_only',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.profiles
  add column if not exists email_verified_at timestamptz,
  add column if not exists approved_by uuid references public.profiles(id) on delete set null,
  add column if not exists approved_at timestamptz,
  add column if not exists status_reason text;

do $$ begin
  alter table public.profiles
    add constraint chk_profiles_email_nonempty check (length(trim(email)) > 3);
exception when duplicate_object then null; end $$;

-- 2B. ACCOUNT APPROVAL HISTORY (Auditable status/role transitions)
create table if not exists public.account_status_history (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  old_status public.account_status,
  new_status public.account_status not null,
  old_role public.user_role,
  new_role public.user_role,
  changed_by uuid references public.profiles(id) on delete set null,
  reason text,
  created_at timestamptz not null default now()
);

-- 2C. SCOUTS (Scouts & Coaches separated cleanly)
create table if not exists public.scouts (
  id uuid primary key references public.profiles(id) on delete cascade,
  sport text not null,
  organisation text,
  experience_years integer not null default 0 check (experience_years >= 0),
  bio text,
  scouting_areas text,
  qualifications text,
  doc_url text,
  email_verified boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.scouts
  add column if not exists application_role public.user_role not null default 'scout',
  add column if not exists verification_status public.account_status not null default 'pending_approval',
  add column if not exists reviewed_by uuid references public.profiles(id) on delete set null,
  add column if not exists reviewed_at timestamptz,
  add column if not exists rejection_reason text,
  add column if not exists updated_at timestamptz not null default now();

do $$ begin
  alter table public.scouts
    add constraint chk_scouts_application_role check (application_role in ('scout', 'coach'));
exception when duplicate_object then null; end $$;

-- Backfill verification_status from profiles for existing rows safely
update public.scouts s
set verification_status = p.status,
    application_role = case when p.role in ('scout', 'coach') then p.role else 'scout' end
from public.profiles p
where s.id = p.id
  and s.verification_status <> p.status;

-- 2D. ATHLETES
create table if not exists public.athletes (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  created_by_scout_id uuid references public.profiles(id) on delete set null,
  tsk_code text unique not null,
  full_name text not null,
  age integer check (age between 10 and 60),
  age_category text not null default 'Senior',
  is_minor boolean not null default false,
  guardian_name text,
  guardian_phone text,
  county text not null,
  town text,
  sport text not null,
  position text not null,
  club text,
  facility_name text,
  height_weight text,
  stats text,
  bio text,
  video_url text,
  photo_url text,
  photo_source text,
  photo_license text,
  verification_status text not null default 'pending_approval',
  visibility public.visibility_level not null default 'verified_scouts_only',
  views integer not null default 0 check (views >= 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.athletes
  add column if not exists guardian_consent boolean not null default false,
  add column if not exists scout_visibility_consent boolean not null default true,
  add column if not exists verified_by uuid references public.profiles(id) on delete set null,
  add column if not exists verified_at timestamptz;

-- Ensure existing verified rows with minors have consistent guardian_consent if guardian info exists
update public.athletes
set guardian_consent = true
where is_minor = true
  and guardian_name is not null
  and guardian_phone is not null
  and guardian_consent = false;

do $$ begin
  alter table public.athletes
    add constraint chk_athletes_verification_status
    check (verification_status in ('pending_approval', 'verified', 'rejected', 'suspended'));
exception when duplicate_object then null; end $$;

do $$ begin
  alter table public.athletes
    add constraint chk_athletes_minor_guardian
    check (
      is_minor = false
      or visibility = 'private'
      or (guardian_name is not null and length(trim(guardian_name)) > 1
          and guardian_phone is not null and length(trim(guardian_phone)) >= 7
          and guardian_consent = true)
    );
exception when duplicate_object then null; end $$;

-- 2E. SCOUTING REPORTS
create table if not exists public.scouting_reports (
  id uuid primary key default gen_random_uuid(),
  scout_id uuid not null references public.profiles(id) on delete cascade,
  athlete_id uuid not null references public.athletes(id) on delete cascade,
  sport text not null,
  rating text not null,
  summary text not null,
  recommendation text,
  created_at timestamptz not null default now()
);

alter table public.scouting_reports
  add column if not exists updated_at timestamptz not null default now(),
  add column if not exists is_archived boolean not null default false,
  add column if not exists history jsonb not null default '[]'::jsonb;

-- 2F. SAVED ATHLETES
create table if not exists public.saved_athletes (
  id uuid primary key default gen_random_uuid(),
  scout_id uuid not null references public.profiles(id) on delete cascade,
  athlete_id uuid not null references public.athletes(id) on delete cascade,
  created_at timestamptz not null default now(),
  unique (scout_id, athlete_id)
);

-- 2G. NOTIFICATIONS
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  body text not null,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

-- 2H. AUDIT LOGS (Tamper-resistant, append-only via triggers/functions)
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references public.profiles(id) on delete set null,
  actor_name text not null,
  action text not null,
  target_type text,
  target_id text,
  created_at timestamptz not null default now()
);

alter table public.audit_logs
  add column if not exists actor_role public.user_role,
  add column if not exists metadata jsonb not null default '{}'::jsonb;

-- -----------------------------------------------------------------------------
-- 3. INDEXES (Performance & RLS Predicate Support)
-- -----------------------------------------------------------------------------
create index if not exists idx_profiles_role_status on public.profiles (role, status);
create index if not exists idx_profiles_email_lower on public.profiles (lower(email));
create index if not exists idx_status_history_profile on public.account_status_history (profile_id, created_at desc);
create index if not exists idx_scouts_status_role on public.scouts (verification_status, application_role);
create index if not exists idx_athletes_sport_county on public.athletes (sport, county);
create index if not exists idx_athletes_verification_vis on public.athletes (verification_status, visibility);
create index if not exists idx_athletes_profile on public.athletes (profile_id) where profile_id is not null;
create index if not exists idx_athletes_scout on public.athletes (created_by_scout_id) where created_by_scout_id is not null;
create index if not exists idx_reports_scout on public.scouting_reports (scout_id, created_at desc);
create index if not exists idx_reports_athlete on public.scouting_reports (athlete_id);
create index if not exists idx_saved_scout on public.saved_athletes (scout_id);
create index if not exists idx_saved_athlete on public.saved_athletes (athlete_id);
create index if not exists idx_notif_user on public.notifications (user_id, is_read, created_at desc);
create index if not exists idx_audit_created on public.audit_logs (created_at desc);
create index if not exists idx_audit_actor on public.audit_logs (actor_id, created_at desc);

-- -----------------------------------------------------------------------------
-- 4. REUSABLE UPDATED_AT TRIGGER FUNCTION
-- -----------------------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  if row(new.*) is distinct from row(old.*) then
    new.updated_at := now();
  end if;
  return new;
end;
$$;

drop trigger if exists trg_profiles_updated_at on public.profiles;
create trigger trg_profiles_updated_at
  before update on public.profiles
  for each row execute function public.set_updated_at();

drop trigger if exists trg_scouts_updated_at on public.scouts;
create trigger trg_scouts_updated_at
  before update on public.scouts
  for each row execute function public.set_updated_at();

drop trigger if exists trg_athletes_updated_at on public.athletes;
create trigger trg_athletes_updated_at
  before update on public.athletes
  for each row execute function public.set_updated_at();

drop trigger if exists trg_scouting_reports_updated_at on public.scouting_reports;
create trigger trg_scouting_reports_updated_at
  before update on public.scouting_reports
  for each row execute function public.set_updated_at();

-- -----------------------------------------------------------------------------
-- 5. HARDENED ROLE & IDENTITY HELPERS (No RLS Recursion, Safe search_path)
-- -----------------------------------------------------------------------------
create or replace function public.is_super_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role = 'super_admin'
      and status = 'verified'
  );
$$;

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role in ('admin', 'super_admin')
      and status = 'verified'
  );
$$;

-- Strict: ONLY verified 'scout' (NOT 'coach') gets scout privileges
create or replace function public.is_verified_scout()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    join public.scouts s on s.id = p.id
    where p.id = auth.uid()
      and p.role = 'scout'
      and p.status = 'verified'
      and s.application_role = 'scout'
      and s.verification_status = 'verified'
  );
$$;

create or replace function public.is_verified_coach()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.profiles p
    join public.scouts s on s.id = p.id
    where p.id = auth.uid()
      and p.role = 'coach'
      and p.status = 'verified'
      and s.verification_status = 'verified'
  );
$$;

revoke all on function public.is_super_admin() from public;
revoke all on function public.is_admin() from public;
revoke all on function public.is_verified_scout() from public;
revoke all on function public.is_verified_coach() from public;
grant execute on function public.is_super_admin(), public.is_admin(), public.is_verified_scout(), public.is_verified_coach() to authenticated, anon;

-- -----------------------------------------------------------------------------
-- 6. TAMPER-PROOF AUDIT LOGGING FUNCTION (No direct user INSERTs)
-- -----------------------------------------------------------------------------
create or replace function public.write_audit_log(
  p_action text,
  p_target_type text default null,
  p_target_id text default null,
  p_metadata jsonb default '{}'::jsonb
)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_name text := 'System';
  v_role public.user_role := null;
  v_log_id uuid;
begin
  if v_uid is not null then
    select full_name, role into v_name, v_role
    from public.profiles
    where id = v_uid;
    v_name := coalesce(v_name, 'Authenticated User');
  end if;

  insert into public.audit_logs (actor_id, actor_name, actor_role, action, target_type, target_id, metadata)
  values (v_uid, v_name, v_role, p_action, p_target_type, p_target_id, coalesce(p_metadata, '{}'::jsonb))
  returning id into v_log_id;

  return v_log_id;
end;
$$;

revoke all on function public.write_audit_log(text, text, text, jsonb) from public;
grant execute on function public.write_audit_log(text, text, text, jsonb) to authenticated;

-- -----------------------------------------------------------------------------
-- 7. AUTH.USERS -> PUBLIC.PROFILES AUTOMATIC TRIGGER (Safe & Hardened)
-- -----------------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public, auth, pg_temp
as $$
declare
  v_meta jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  v_req_role text := lower(coalesce(v_meta->>'role', 'athlete'));
  v_safe_role public.user_role;
  v_status public.account_status;
  v_full_name text;
begin
  -- NEVER trust metadata for admin/super_admin privileges
  v_safe_role := case
    when v_req_role in ('athlete', 'scout', 'coach') then v_req_role::public.user_role
    else 'athlete'::public.user_role
  end;

  v_status := case
    when new.email_confirmed_at is not null then 'pending_approval'::public.account_status
    else 'pending_email'::public.account_status
  end;

  v_full_name := coalesce(nullif(trim(v_meta->>'full_name'), ''), split_part(new.email, '@', 1));

  insert into public.profiles (
    id, role, full_name, email, phone, county, town, status, email_verified_at
  )
  values (
    new.id,
    v_safe_role,
    v_full_name,
    lower(new.email),
    nullif(trim(v_meta->>'phone'), ''),
    nullif(trim(v_meta->>'county'), ''),
    nullif(trim(v_meta->>'town'), ''),
    v_status,
    new.email_confirmed_at
  )
  on conflict (id) do update
    set email = excluded.email,
        email_verified_at = coalesce(public.profiles.email_verified_at, excluded.email_verified_at);

  -- Create scout/coach application row if requested
  if v_safe_role in ('scout', 'coach') then
    insert into public.scouts (
      id, sport, organisation, experience_years, qualifications,
      application_role, verification_status, email_verified
    )
    values (
      new.id,
      coalesce(nullif(trim(v_meta->>'sport'), ''), 'Football'),
      nullif(trim(v_meta->>'organisation'), ''),
      greatest(0, coalesce((v_meta->>'experience_years')::int, 0)),
      nullif(trim(v_meta->>'qualifications'), ''),
      v_safe_role,
      v_status,
      (new.email_confirmed_at is not null)
    )
    on conflict (id) do nothing;
  end if;

  insert into public.account_status_history (profile_id, old_status, new_status, old_role, new_role, changed_by, reason)
  values (new.id, null, v_status, null, v_safe_role, new.id, 'User registration');

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Sync email confirmation -> pending_approval (never auto-verifies scouts/coaches)
create or replace function public.handle_user_email_confirmed()
returns trigger
language plpgsql
security definer
set search_path = public, auth, pg_temp
as $$
begin
  if old.email_confirmed_at is null and new.email_confirmed_at is not null then
    update public.profiles
    set email_verified_at = new.email_confirmed_at,
        status = case when status = 'pending_email' then 'pending_approval'::public.account_status else status end
    where id = new.id;

    update public.scouts
    set email_verified = true,
        verification_status = case when verification_status = 'pending_email' then 'pending_approval'::public.account_status else verification_status end
    where id = new.id;
  end if;
  return new;
end;
$$;

drop trigger if exists on_auth_user_email_confirmed on auth.users;
create trigger on_auth_user_email_confirmed
  after update of email_confirmed_at on auth.users
  for each row execute function public.handle_user_email_confirmed();

-- -----------------------------------------------------------------------------
-- 8. DATABASE-LEVEL PRIVILEGE & INTEGRITY TRIGGERS
-- -----------------------------------------------------------------------------

-- 8A. Prevent self-promotion or unauthorized status/role changes on profiles
create or replace function public.protect_profile_privileges()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_caller_is_admin boolean := public.is_admin();
  v_caller_is_super boolean := public.is_super_admin();
  v_is_privileged_session boolean := (current_user in ('postgres', 'supabase_admin', 'service_role'));
begin
  if not v_is_privileged_session then
    -- Only super_admin can assign/revoke super_admin or admin roles
    if new.role is distinct from old.role then
      if not v_caller_is_admin then
        raise exception 'Forbidden: only administrators can change user roles';
      end if;
      if (new.role in ('super_admin', 'admin') or old.role in ('super_admin', 'admin')) and not v_caller_is_super then
        raise exception 'Forbidden: only super_admin can manage administrative roles';
      end if;
    end if;

    -- Only admins can change account status or approval metadata
    if new.status is distinct from old.status
       or new.approved_by is distinct from old.approved_by
       or new.approved_at is distinct from old.approved_at then
      if not v_caller_is_admin then
        raise exception 'Forbidden: only administrators can change account verification status';
      end if;
      if new.status = 'verified' then
        new.approved_by := coalesce(new.approved_by, auth.uid());
        new.approved_at := coalesce(new.approved_at, now());
      end if;
    end if;
  end if;

  if new.status is distinct from old.status or new.role is distinct from old.role then
    insert into public.account_status_history (profile_id, old_status, new_status, old_role, new_role, changed_by, reason)
    values (new.id, old.status, new.status, old.role, new.role, auth.uid(), new.status_reason);

    perform public.write_audit_log(
      'Profile role/status updated',
      'profile',
      new.id::text,
      jsonb_build_object('old_role', old.role, 'new_role', new.role, 'old_status', old.status, 'new_status', new.status)
    );
  end if;

  return new;
end;
$$;

drop trigger if exists trg_protect_profile_privileges on public.profiles;
create trigger trg_protect_profile_privileges
  before update on public.profiles
  for each row execute function public.protect_profile_privileges();

-- 8B. Protect scouts table verification fields from self-approval
create or replace function public.protect_scout_verification()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_is_admin boolean := public.is_admin();
  v_is_privileged boolean := (current_user in ('postgres', 'supabase_admin', 'service_role'));
begin
  if not v_is_privileged and not v_is_admin then
    if tg_op = 'INSERT' then
      new.verification_status := 'pending_approval';
      new.reviewed_by := null;
      new.reviewed_at := null;
      new.rejection_reason := null;
    elsif tg_op = 'UPDATE' then
      if new.verification_status is distinct from old.verification_status
         or new.application_role is distinct from old.application_role
         or new.reviewed_by is distinct from old.reviewed_by
         or new.reviewed_at is distinct from old.reviewed_at then
        raise exception 'Forbidden: only administrators can modify scout/coach verification status';
      end if;
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_protect_scout_verification on public.scouts;
create trigger trg_protect_scout_verification
  before insert or update on public.scouts
  for each row execute function public.protect_scout_verification();

-- 8C. Protect athletes verification_status & ownership fields
create or replace function public.protect_athlete_integrity()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_is_admin boolean := public.is_admin();
  v_is_privileged boolean := (current_user in ('postgres', 'supabase_admin', 'service_role'));
begin
  if not v_is_privileged and not v_is_admin then
    if tg_op = 'INSERT' then
      new.verification_status := 'pending_approval';
      new.verified_by := null;
      new.verified_at := null;
      new.views := 0;
    elsif tg_op = 'UPDATE' then
      if new.verification_status is distinct from old.verification_status
         or new.verified_by is distinct from old.verified_by
         or new.verified_at is distinct from old.verified_at
         or new.profile_id is distinct from old.profile_id
         or new.created_by_scout_id is distinct from old.created_by_scout_id then
        raise exception 'Forbidden: only administrators can verify athletes or reassign ownership';
      end if;
    end if;
  elsif tg_op = 'UPDATE' and new.verification_status is distinct from old.verification_status then
    if new.verification_status = 'verified' then
      new.verified_by := coalesce(new.verified_by, auth.uid());
      new.verified_at := coalesce(new.verified_at, now());
    end if;
    perform public.write_audit_log(
      'Athlete verification updated',
      'athlete',
      new.id::text,
      jsonb_build_object('old_status', old.verification_status, 'new_status', new.verification_status)
    );
  end if;
  return new;
end;
$$;

drop trigger if exists trg_protect_athlete_integrity on public.athletes;
create trigger trg_protect_athlete_integrity
  before insert or update on public.athletes
  for each row execute function public.protect_athlete_integrity();

-- 8D. Preserve scouting report history & prevent ownership transfer
create or replace function public.protect_scouting_report()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if new.scout_id is distinct from old.scout_id and not public.is_admin() then
    raise exception 'Forbidden: cannot reassign scouting report ownership';
  end if;

  if new.rating is distinct from old.rating
     or new.summary is distinct from old.summary
     or new.recommendation is distinct from old.recommendation then
    new.history := coalesce(old.history, '[]'::jsonb) || jsonb_build_object(
      'edited_at', now(),
      'edited_by', auth.uid(),
      'rating', old.rating,
      'summary', old.summary,
      'recommendation', old.recommendation
    );
  end if;

  return new;
end;
$$;

drop trigger if exists trg_protect_scouting_report on public.scouting_reports;
create trigger trg_protect_scouting_report
  before update on public.scouting_reports
  for each row execute function public.protect_scouting_report();

-- -----------------------------------------------------------------------------
-- 9. ADMIN RPC WORKFLOWS (Atomic Approval + Audit Log)
-- -----------------------------------------------------------------------------
create or replace function public.admin_review_account(
  p_target_profile_id uuid,
  p_new_status public.account_status,
  p_reason text default null
)
returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: administrator privileges required';
  end if;

  update public.profiles
  set status = p_new_status,
      status_reason = p_reason,
      approved_by = case when p_new_status = 'verified' then auth.uid() else approved_by end,
      approved_at = case when p_new_status = 'verified' then now() else approved_at end
  where id = p_target_profile_id;

  update public.scouts
  set verification_status = p_new_status,
      reviewed_by = auth.uid(),
      reviewed_at = now(),
      rejection_reason = case when p_new_status in ('rejected', 'suspended') then p_reason else null end
  where id = p_target_profile_id;

  insert into public.notifications (user_id, title, body)
  values (
    p_target_profile_id,
    'Account Status Updated',
    'Your Talent Scout Kenya account status is now: ' || p_new_status::text ||
    case when p_reason is not null then ' (' || p_reason || ')' else '' end
  );
end;
$$;

revoke all on function public.admin_review_account(uuid, public.account_status, text) from public;
grant execute on function public.admin_review_account(uuid, public.account_status, text) to authenticated;

-- -----------------------------------------------------------------------------
-- 10. HARDENED ROW LEVEL SECURITY (Drop & Recreate Safely)
-- -----------------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.account_status_history enable row level security;
alter table public.scouts enable row level security;
alter table public.athletes enable row level security;
alter table public.scouting_reports enable row level security;
alter table public.saved_athletes enable row level security;
alter table public.notifications enable row level security;
alter table public.audit_logs enable row level security;

-- PROFILES
drop policy if exists "Users view own profile or admins view all" on public.profiles;
drop policy if exists "Users insert own profile" on public.profiles;
drop policy if exists "Users update own profile (non-privilege fields) or admin updates any" on public.profiles;

create policy "profiles_select_policy"
  on public.profiles for select
  using (
    id = auth.uid()
    or public.is_admin()
    or (visibility = 'public' and status = 'verified')
  );

create policy "profiles_insert_self_nonprivileged"
  on public.profiles for insert
  with check (
    id = auth.uid()
    and role in ('athlete', 'scout', 'coach')
    and status in ('pending_email', 'pending_approval')
  );

create policy "profiles_update_self_or_admin"
  on public.profiles for update
  using (id = auth.uid() or public.is_admin())
  with check (id = auth.uid() or public.is_admin());

-- ACCOUNT STATUS HISTORY
drop policy if exists "history_select_own_or_admin" on public.account_status_history;
create policy "history_select_own_or_admin"
  on public.account_status_history for select
  using (profile_id = auth.uid() or public.is_admin());

-- SCOUTS
drop policy if exists "Scouts view own record or admins view all" on public.scouts;
drop policy if exists "Scouts insert own record" on public.scouts;
drop policy if exists "Scouts update own record or admins update any" on public.scouts;

create policy "scouts_select_own_or_admin"
  on public.scouts for select
  using (id = auth.uid() or public.is_admin());

create policy "scouts_insert_own"
  on public.scouts for insert
  with check (id = auth.uid() and verification_status in ('pending_email', 'pending_approval'));

create policy "scouts_update_own_or_admin"
  on public.scouts for update
  using (id = auth.uid() or public.is_admin())
  with check (id = auth.uid() or public.is_admin());

-- ATHLETES
drop policy if exists "Public athletes visible to all; scout-only to verified scouts/admins; private to owner/admin" on public.athletes;
drop policy if exists "Verified scouts, athletes, and admins can register athletes" on public.athletes;
drop policy if exists "Owners, registering scouts, and admins can update athletes" on public.athletes;

create policy "athletes_select_visibility_verified"
  on public.athletes for select
  using (
    profile_id = auth.uid()
    or created_by_scout_id = auth.uid()
    or public.is_admin()
    or (
      verification_status = 'verified'
      and (is_minor = false or guardian_consent = true)
      and (
        visibility = 'public'
        or (visibility = 'verified_scouts_only' and scout_visibility_consent = true and public.is_verified_scout())
      )
    )
  );

create policy "athletes_insert_authorized"
  on public.athletes for insert
  with check (
    public.is_admin()
    or (public.is_verified_scout() and created_by_scout_id = auth.uid())
    or (profile_id = auth.uid() and exists (
      select 1 from public.profiles p where p.id = auth.uid() and p.status not in ('suspended', 'rejected')
    ))
  );

create policy "athletes_update_owner_or_admin"
  on public.athletes for update
  using (profile_id = auth.uid() or created_by_scout_id = auth.uid() or public.is_admin())
  with check (profile_id = auth.uid() or created_by_scout_id = auth.uid() or public.is_admin());

-- SCOUTING REPORTS (Strict per-scout isolation; explicit per-operation policies)
drop policy if exists "Scouts read own reports; admins read all" on public.scouting_reports;
drop policy if exists "Verified scouts insert own reports" on public.scouting_reports;
drop policy if exists "Scouts update/delete own reports" on public.scouting_reports;

create policy "reports_select_own_or_admin"
  on public.scouting_reports for select
  using (
    (scout_id = auth.uid() and public.is_verified_scout())
    or public.is_admin()
  );

create policy "reports_insert_verified_scout"
  on public.scouting_reports for insert
  with check (
    (scout_id = auth.uid() and public.is_verified_scout())
    or public.is_admin()
  );

create policy "reports_update_own_or_admin"
  on public.scouting_reports for update
  using ((scout_id = auth.uid() and public.is_verified_scout()) or public.is_admin())
  with check ((scout_id = auth.uid() and public.is_verified_scout()) or public.is_admin());

create policy "reports_delete_own_or_admin"
  on public.scouting_reports for delete
  using ((scout_id = auth.uid() and public.is_verified_scout()) or public.is_admin());

-- SAVED ATHLETES
drop policy if exists "Scouts manage own saved athletes" on public.saved_athletes;
create policy "saved_athletes_manage_own"
  on public.saved_athletes for all
  using ((scout_id = auth.uid() and public.is_verified_scout()) or public.is_admin())
  with check ((scout_id = auth.uid() and public.is_verified_scout()) or public.is_admin());

-- NOTIFICATIONS
drop policy if exists "Users view and update own notifications" on public.notifications;
create policy "notifications_select_own"
  on public.notifications for select
  using (user_id = auth.uid() or public.is_admin());

create policy "notifications_update_own"
  on public.notifications for update
  using (user_id = auth.uid() or public.is_admin())
  with check (user_id = auth.uid() or public.is_admin());

create policy "notifications_insert_admin_only"
  on public.notifications for insert
  with check (public.is_admin());

-- AUDIT LOGS (Read-only for admins; writes ONLY via write_audit_log() / triggers)
drop policy if exists "Admins read audit logs; authenticated users append" on public.audit_logs;
drop policy if exists "Authenticated users insert audit logs" on public.audit_logs;

create policy "audit_logs_select_admin_only"
  on public.audit_logs for select
  using (public.is_admin());

revoke insert, update, delete on public.audit_logs from anon, authenticated;

-- -----------------------------------------------------------------------------
-- 11. SUPABASE STORAGE BUCKETS & PATH-SCOPED RLS POLICIES
-- -----------------------------------------------------------------------------
insert into storage.buckets (id, name, public)
values ('athlete-photos', 'athlete-photos', true)
on conflict (id) do update set public = true;

insert into storage.buckets (id, name, public)
values ('scout-photos', 'scout-photos', true)
on conflict (id) do update set public = true;

insert into storage.buckets (id, name, public)
values ('verification-docs', 'verification-docs', false)
on conflict (id) do update set public = false;

drop policy if exists "Public read athlete & scout photos" on storage.objects;
drop policy if exists "Authenticated users upload photos" on storage.objects;
drop policy if exists "storage_public_read_photos" on storage.objects;
drop policy if exists "storage_private_read_verification_docs" on storage.objects;
drop policy if exists "storage_insert_own_folder" on storage.objects;
drop policy if exists "storage_update_own_folder" on storage.objects;
drop policy if exists "storage_delete_own_folder" on storage.objects;

-- Public read ONLY for athlete-photos & scout-photos
create policy "storage_public_read_photos"
  on storage.objects for select
  using (bucket_id in ('athlete-photos', 'scout-photos'));

-- Private read ONLY for owner or verified admin on verification-docs (for signed URLs)
create policy "storage_private_read_verification_docs"
  on storage.objects for select
  using (
    bucket_id = 'verification-docs'
    and (
      (storage.foldername(name))[1] = auth.uid()::text
      or public.is_admin()
    )
  );

-- Path-scoped INSERT: users can only upload under <auth.uid()>/...
create policy "storage_insert_own_folder"
  on storage.objects for insert
  with check (
    bucket_id in ('athlete-photos', 'scout-photos', 'verification-docs')
    and auth.uid() is not null
    and (storage.foldername(name))[1] = auth.uid()::text
  );

-- Path-scoped UPDATE & DELETE
create policy "storage_update_own_folder"
  on storage.objects for update
  using (
    bucket_id in ('athlete-photos', 'scout-photos', 'verification-docs')
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  );

create policy "storage_delete_own_folder"
  on storage.objects for delete
  using (
    bucket_id in ('athlete-photos', 'scout-photos', 'verification-docs')
    and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin())
  );

commit;