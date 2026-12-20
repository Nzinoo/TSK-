-- =============================================================================
-- TALENT SCOUT KENYA (TSK) — PROPOSED SECURITY CORRECTION MIGRATION (REV 2)
-- STATUS: PROPOSED FOR INDEPENDENT REVIEW — DO NOT RUN ON LIVE PRODUCTION FIRST
-- Target: Supabase PostgreSQL 15+ (Idempotent, Non-Destructive)
--
-- SECOND REVIEW CORRECTIONS:
--   1. ELIMINATED user-settable `tsk.allow_privileged_write` GUC flag.
--      Replaced with unforgeable `tsk_internal.authorized_ops` table inside a
--      private, ungranted schema (`REVOKE ALL FROM PUBLIC, anon, authenticated`).
--      Grants are scoped to (txid_current(), op, target_id) and deleted immediately.
--   2. EXPLICIT inventory & DROP of ALL legacy permissive policies on profiles,
--      scouts, athletes, account_status_history, scouting_reports, and storage.objects
--      plus a runtime diagnostic check warning if any unexpected permissive policy remains.
--   3. REMOVED `v_is_admin` bypass from `protect_athlete_integrity()` and dropped
--      `athletes_update_admin`. Added narrow RPCs: `admin_verify_athlete()`,
--      `admin_update_athlete_safeguarding()`, `super_admin_reassign_athlete_ownership()`.
--   4. HARDENED every SECURITY DEFINER function: explicit `search_path`, `REVOKE ALL
--      FROM PUBLIC`, explicit least-privilege `GRANT EXECUTE`, caller auth checks.
--      `write_audit_log()` is strictly non-callable by anon/authenticated.
--   5. STORAGE inventory & replacement for athlete-photos, scout-photos, and
--      verification-docs (owner-only `<auth.uid()>/...` writes/updates, private docs).
--   6. GUARDIAN PRIVACY: new `public.athlete_safeguarding` table (owner/admin SELECT
--      only, RPC-only writes), column-level SELECT revocation of `guardian_name` and
--      `guardian_phone` on `public.athletes`, and safe `public.athletes_public_directory` view.
-- =============================================================================
begin;

-- -----------------------------------------------------------------------------
-- 1. PRIVATE INTERNAL AUTHORIZATION SCHEMA (Unforgeable; replaces GUC flag)
-- -----------------------------------------------------------------------------
create schema if not exists tsk_internal;

revoke all on schema tsk_internal
from
  public,
  anon,
  authenticated;

create table if not exists tsk_internal.authorized_ops (
  txid bigint not null default txid_current(),
  op text not null,
  target_id uuid not null,
  actor_id uuid,
  created_at timestamptz not null default now(),
  primary key (txid, op, target_id)
);

-- Belt-and-suspenders: RLS on with zero policies + all privileges revoked
alter table tsk_internal.authorized_ops enable row level security;

revoke all on table tsk_internal.authorized_ops
from
  public,
  anon,
  authenticated;

-- Grant an exact single-operation token inside the current transaction
-- Callable ONLY by internal SECURITY DEFINER functions (never by clients)
create or replace function tsk_internal.authorize_op (
  p_op text,
  p_target_id uuid,
  p_actor_id uuid default auth.uid ()
) returns void language sql security definer
set
  search_path = tsk_internal,
  pg_temp as $$
  insert into tsk_internal.authorized_ops (txid, op, target_id, actor_id)
  values (txid_current(), p_op, p_target_id, p_actor_id)
  on conflict (txid, op, target_id) do nothing;
$$;

create or replace function tsk_internal.revoke_op (p_op text, p_target_id uuid) returns void language sql security definer
set
  search_path = tsk_internal,
  pg_temp as $$
  delete from tsk_internal.authorized_ops
  where txid = txid_current()
    and op = p_op
    and target_id = p_target_id;
$$;

-- Returns true ONLY when either:
--   (a) a trusted SECURITY DEFINER RPC explicitly inserted (txid_current(), op, target_id), OR
--   (b) a direct migration/console session runs as postgres/supabase_admin with NO JWT claims.
create or replace function tsk_internal.is_authorized_op (p_op text, p_target_id uuid) returns boolean language sql stable security definer
set
  search_path = tsk_internal,
  pg_temp as $$
  select exists (
    select 1 from tsk_internal.authorized_ops
    where txid = txid_current()
      and op = p_op
      and target_id = p_target_id
  )
  or (
    session_user in ('postgres', 'supabase_admin')
    and auth.uid() is null
    and coalesce(current_setting('request.jwt.claim.sub', true), '') = ''
    and coalesce(current_setting('request.jwt.claims', true), '') = ''
  );
$$;

revoke all on function tsk_internal.authorize_op (text, uuid, uuid)
from
  public,
  anon,
  authenticated;

revoke all on function tsk_internal.revoke_op (text, uuid)
from
  public,
  anon,
  authenticated;

revoke all on function tsk_internal.is_authorized_op (text, uuid)
from
  public,
  anon,
  authenticated;

-- -----------------------------------------------------------------------------
-- 2. SAFE ROLE HELPERS (SECURITY DEFINER, strict search_path, zero recursion)
-- -----------------------------------------------------------------------------
create or replace function public.is_super_admin () returns boolean language sql stable security definer
set
  search_path = public,
  pg_temp as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role = 'super_admin'
      and status = 'verified'
  );
$$;

create or replace function public.is_admin () returns boolean language sql stable security definer
set
  search_path = public,
  pg_temp as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role in ('admin', 'super_admin')
      and status = 'verified'
  );
$$;

create or replace function public.is_verified_scout () returns boolean language sql stable security definer
set
  search_path = public,
  pg_temp as $$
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

create or replace function public.is_verified_coach () returns boolean language sql stable security definer
set
  search_path = public,
  pg_temp as $$
  select exists (
    select 1 from public.profiles p
    join public.scouts s on s.id = p.id
    where p.id = auth.uid()
      and p.role = 'coach'
      and p.status = 'verified'
      and s.verification_status = 'verified'
  );
$$;

revoke all on function public.is_super_admin ()
from
  public;

revoke all on function public.is_admin ()
from
  public;

revoke all on function public.is_verified_scout ()
from
  public;

revoke all on function public.is_verified_coach ()
from
  public;

grant
execute on function public.is_super_admin (),
public.is_admin (),
public.is_verified_scout (),
public.is_verified_coach () to authenticated,
anon;

-- -----------------------------------------------------------------------------
-- 3. AUDIT LOG WRITER (Server/RPC-only — cannot be forged by clients)
-- -----------------------------------------------------------------------------
create or replace function public.write_audit_log (
  p_action text,
  p_target_type text default null,
  p_target_id text default null,
  p_metadata jsonb default '{}'::jsonb
) returns uuid language plpgsql security definer
set
  search_path = public,
  pg_temp as $$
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

-- Strictly internal: NO direct client calls from public, anon, or authenticated
revoke all on function public.write_audit_log (text, text, text, jsonb)
from
  public,
  anon,
  authenticated;

-- Audit table itself is append-only via triggers/RPCs; admins read only
revoke insert,
update,
delete on public.audit_logs
from
  anon,
  authenticated;

-- -----------------------------------------------------------------------------
-- 4. SAFE AUTH TRIGGER (handle_new_user) — Uses tsk_internal.authorize_op
-- -----------------------------------------------------------------------------
create or replace function public.handle_new_user () returns trigger language plpgsql security definer
set
  search_path = public,
  auth,
  tsk_internal,
  pg_temp as $$
declare
  v_meta jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  v_req_role text := lower(coalesce(v_meta->>'role', 'athlete'));
  v_safe_role public.user_role;
  v_status public.account_status;
  v_full_name text;
  v_exp_raw text := trim(coalesce(v_meta->>'experience_years', '0'));
  v_exp_years int := 0;
begin
  -- Never trust signup metadata for admin/super_admin privileges
  v_safe_role := case
    when v_req_role in ('athlete', 'scout', 'coach') then v_req_role::public.user_role
    else 'athlete'::public.user_role
  end;

  v_status := case
    when new.email_confirmed_at is not null then 'pending_approval'::public.account_status
    else 'pending_email'::public.account_status
  end;

  if v_exp_raw ~ '^[0-9]{1,3}$' then
    v_exp_years := greatest(0, v_exp_raw::int);
  end if;

  v_full_name := coalesce(nullif(trim(v_meta->>'full_name'), ''), split_part(new.email, '@', 1));

  perform tsk_internal.authorize_op('auth_signup', new.id, new.id);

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

  if v_safe_role in ('scout', 'coach') then
    insert into public.scouts (
      id, sport, organisation, experience_years, qualifications,
      application_role, verification_status, email_verified
    )
    values (
      new.id,
      coalesce(nullif(trim(v_meta->>'sport'), ''), 'Football'),
      nullif(trim(v_meta->>'organisation'), ''),
      v_exp_years,
      nullif(trim(v_meta->>'qualifications'), ''),
      v_safe_role,
      v_status,
      (new.email_confirmed_at is not null)
    )
    on conflict (id) do nothing;
  end if;

  insert into public.account_status_history (profile_id, old_status, new_status, old_role, new_role, changed_by, reason)
  values (new.id, null, v_status, null, v_safe_role, new.id, 'User registration');

  perform tsk_internal.revoke_op('auth_signup', new.id);
  return new;
exception when others then
  perform tsk_internal.revoke_op('auth_signup', new.id);
  raise;
end;
$$;

revoke all on function public.handle_new_user ()
from
  public,
  anon,
  authenticated;

-- Sync email confirmation -> pending_approval (never auto-verifies scouts/coaches)
create or replace function public.handle_user_email_confirmed () returns trigger language plpgsql security definer
set
  search_path = public,
  auth,
  tsk_internal,
  pg_temp as $$
begin
  if old.email_confirmed_at is null and new.email_confirmed_at is not null then
    perform tsk_internal.authorize_op('email_confirm', new.id, new.id);

    update public.profiles
    set email_verified_at = new.email_confirmed_at,
        status = case when status = 'pending_email' then 'pending_approval'::public.account_status else status end
    where id = new.id;

    update public.scouts
    set email_verified = true,
        verification_status = case when verification_status = 'pending_email' then 'pending_approval'::public.account_status else verification_status end
    where id = new.id;

    perform tsk_internal.revoke_op('email_confirm', new.id);
  end if;
  return new;
exception when others then
  perform tsk_internal.revoke_op('email_confirm', new.id);
  raise;
end;
$$;

revoke all on function public.handle_user_email_confirmed ()
from
  public,
  anon,
  authenticated;

-- -----------------------------------------------------------------------------
-- 5. GUARDIAN PRIVACY — DEDICATED SAFEGUARDING TABLE & SAFE DIRECTORY VIEW
-- -----------------------------------------------------------------------------
create table if not exists public.athlete_safeguarding (
  athlete_id uuid primary key references public.athletes (id) on delete cascade,
  is_minor boolean not null default false,
  guardian_name text,
  guardian_phone text,
  guardian_consent boolean not null default false,
  consent_verified_at timestamptz,
  updated_at timestamptz not null default now(),
  updated_by uuid references public.profiles (id) on delete set null
);

alter table public.athlete_safeguarding enable row level security;

-- Backfill existing safeguarding rows from public.athletes non-destructively
insert into
  public.athlete_safeguarding (
    athlete_id,
    is_minor,
    guardian_name,
    guardian_phone,
    guardian_consent,
    consent_verified_at
  )
select
  a.id,
  a.is_minor,
  a.guardian_name,
  a.guardian_phone,
  a.guardian_consent,
  case
    when a.guardian_consent then coalesce(a.verified_at, a.updated_at, now())
    else null
  end
from
  public.athletes a
where
  a.is_minor = true
  or a.guardian_name is not null
  or a.guardian_phone is not null
on conflict (athlete_id) do nothing;

-- Revoke direct SELECT on guardian PII columns from public/scouts/athletes on public.athletes
-- (Scouts & public must use athletes_public_directory; owners/admins read athlete_safeguarding)
revoke
select
  on public.athletes
from
  anon,
  authenticated;

grant
select
  (
    id,
    profile_id,
    created_by_scout_id,
    tsk_code,
    full_name,
    age,
    age_category,
    is_minor,
    county,
    town,
    sport,
    position,
    club,
    facility_name,
    height_weight,
    stats,
    bio,
    video_url,
    photo_url,
    photo_source,
    photo_license,
    verification_status,
    visibility,
    views,
    created_at,
    updated_at,
    guardian_consent,
    scout_visibility_consent,
    verified_by,
    verified_at
  ) on public.athletes to anon,
  authenticated;

-- Public/scout safe directory view (zero guardian PII; respects caller RLS)
create or replace view public.athletes_public_directory
with
  (security_invoker = true) as
select
  id,
  tsk_code,
  full_name,
  age,
  age_category,
  is_minor,
  guardian_consent,
  county,
  town,
  sport,
  position,
  club,
  facility_name,
  height_weight,
  stats,
  bio,
  video_url,
  photo_url,
  photo_source,
  photo_license,
  verification_status,
  visibility,
  views,
  created_at,
  updated_at
from
  public.athletes;

grant
select
  on public.athletes_public_directory to anon,
  authenticated;

-- RLS on athlete_safeguarding: strictly athlete owner + verified admins.
-- NO scouts. NO coaches. NO anon.
drop policy if exists "safeguarding_select_owner_or_admin" on public.athlete_safeguarding;

create policy "safeguarding_select_owner_or_admin" on public.athlete_safeguarding for
select
  using (
    public.is_admin ()
    or exists (
      select
        1
      from
        public.athletes a
      where
        a.id = athlete_safeguarding.athlete_id
        and a.profile_id = auth.uid ()
    )
  );

-- Direct client INSERT/UPDATE/DELETE blocked; managed strictly via RPC
revoke insert,
update,
delete on public.athlete_safeguarding
from
  anon,
  authenticated;

-- -----------------------------------------------------------------------------
-- 6. HARDENED INTEGRITY TRIGGERS (No GUC flag; no v_is_admin bypass!)
-- -----------------------------------------------------------------------------
-- 6A. Profiles trigger
create or replace function public.protect_profile_privileges () returns trigger language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
declare
  v_allowed boolean :=
    tsk_internal.is_authorized_op('profile_review', new.id)
    or tsk_internal.is_authorized_op('admin_role_manage', new.id)
    or tsk_internal.is_authorized_op('auth_signup', new.id)
    or tsk_internal.is_authorized_op('email_confirm', new.id);
begin
  if not v_allowed then
    if new.id is distinct from old.id then
      raise exception 'Forbidden: profile id cannot be changed';
    end if;
    if new.role is distinct from old.role then
      raise exception 'Forbidden: role cannot be changed directly; use super_admin_manage_admin_role RPC';
    end if;
    if new.status is distinct from old.status then
      raise exception 'Forbidden: account status cannot be changed directly; use admin_review_account RPC';
    end if;
    if new.approved_by is distinct from old.approved_by
       or new.approved_at is distinct from old.approved_at
       or new.status_reason is distinct from old.status_reason then
      raise exception 'Forbidden: approval metadata cannot be changed directly';
    end if;
    if new.email is distinct from old.email
       or new.email_verified_at is distinct from old.email_verified_at then
      raise exception 'Forbidden: email verification fields are managed by Auth';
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

create trigger trg_protect_profile_privileges before
update on public.profiles for each row
execute function public.protect_profile_privileges ();

-- 6B. Scouts trigger
create or replace function public.protect_scout_verification () returns trigger language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
declare
  v_allowed boolean :=
    tsk_internal.is_authorized_op('profile_review', new.id)
    or tsk_internal.is_authorized_op('auth_signup', new.id)
    or tsk_internal.is_authorized_op('email_confirm', new.id);
begin
  if not v_allowed then
    if tg_op = 'INSERT' then
      new.verification_status := 'pending_approval';
      new.reviewed_by := null;
      new.reviewed_at := null;
      new.rejection_reason := null;
      new.email_verified := false;
    elsif tg_op = 'UPDATE' then
      if new.id is distinct from old.id
         or new.verification_status is distinct from old.verification_status
         or new.application_role is distinct from old.application_role
         or new.reviewed_by is distinct from old.reviewed_by
         or new.reviewed_at is distinct from old.reviewed_at
         or new.rejection_reason is distinct from old.rejection_reason
         or new.email_verified is distinct from old.email_verified then
        raise exception 'Forbidden: scout verification and review fields require admin_review_account RPC';
      end if;
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_protect_scout_verification on public.scouts;

create trigger trg_protect_scout_verification before insert
or
update on public.scouts for each row
execute function public.protect_scout_verification ();

-- 6C. Athletes trigger — NO `v_is_admin` bypass!
--     Every protected field requires its exact narrowly-scoped RPC op.
create or replace function public.protect_athlete_integrity () returns trigger language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
declare
  v_can_verify boolean := tsk_internal.is_authorized_op('athlete_verify', new.id);
  v_can_safeguard boolean := tsk_internal.is_authorized_op('athlete_safeguard', new.id);
  v_can_reassign boolean := tsk_internal.is_authorized_op('athlete_reassign', new.id);
begin
  if tg_op = 'INSERT' then
    if not v_can_verify then
      new.verification_status := 'pending_approval';
      new.verified_by := null;
      new.verified_at := null;
      new.views := 0;
    end if;
    return new;
  end if;

  -- UPDATE protections (applies equally to ordinary users AND ordinary admins!)
  if new.id is distinct from old.id or new.tsk_code is distinct from old.tsk_code then
    raise exception 'Forbidden: athlete immutable identity cannot be changed';
  end if;

  if (new.verification_status is distinct from old.verification_status
      or new.verified_by is distinct from old.verified_by
      or new.verified_at is distinct from old.verified_at)
     and not v_can_verify then
    raise exception 'Forbidden: athlete verification requires admin_verify_athlete RPC';
  end if;

  if (new.profile_id is distinct from old.profile_id
      or new.created_by_scout_id is distinct from old.created_by_scout_id)
     and not v_can_reassign then
    raise exception 'Forbidden: athlete ownership reassignment requires super_admin_reassign_athlete_ownership RPC';
  end if;

  if (new.is_minor is distinct from old.is_minor
      or new.guardian_name is distinct from old.guardian_name
      or new.guardian_phone is distinct from old.guardian_phone
      or new.guardian_consent is distinct from old.guardian_consent)
     and not v_can_safeguard then
    raise exception 'Forbidden: athlete safeguarding fields require admin_update_athlete_safeguarding RPC';
  end if;

  if new.views is distinct from old.views and not v_can_verify then
    raise exception 'Forbidden: athlete view counters cannot be modified directly';
  end if;

  if new.verification_status is distinct from old.verification_status and v_can_verify then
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

create trigger trg_protect_athlete_integrity before insert
or
update on public.athletes for each row
execute function public.protect_athlete_integrity ();

-- -----------------------------------------------------------------------------
-- 7. COLUMN-LEVEL PERMISSIONS (Least-Privilege Defense in Depth)
-- -----------------------------------------------------------------------------
revoke
update on public.profiles
from
  anon,
  authenticated;

grant
update (
  full_name,
  phone,
  county,
  town,
  avatar_url,
  visibility
) on public.profiles to authenticated;

revoke
update on public.scouts
from
  anon,
  authenticated;

grant
update (
  sport,
  organisation,
  experience_years,
  bio,
  scouting_areas,
  qualifications,
  doc_url
) on public.scouts to authenticated;

revoke
update on public.athletes
from
  anon,
  authenticated;

grant
update (
  full_name,
  age,
  age_category,
  county,
  town,
  sport,
  position,
  club,
  facility_name,
  height_weight,
  stats,
  bio,
  video_url,
  photo_url,
  photo_source,
  photo_license,
  visibility,
  scout_visibility_consent
) on public.athletes to authenticated;

-- -----------------------------------------------------------------------------
-- 8. NARROWLY AUTHORIZED ADMINISTRATIVE RPCs
-- -----------------------------------------------------------------------------
-- 8A. Review athlete, scout, or coach account (no self-review; no admin/super_admin targets)
create or replace function public.admin_review_account (
  p_target_profile_id uuid,
  p_new_status public.account_status,
  p_reason text default null
) returns void language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
declare
  v_caller uuid := auth.uid();
  v_target_role public.user_role;
begin
  if not public.is_admin() then
    raise exception 'Forbidden: verified administrator privileges required';
  end if;
  if p_target_profile_id is null then
    raise exception 'Invalid target profile id';
  end if;
  if p_target_profile_id = v_caller then
    raise exception 'Forbidden: administrators cannot review their own account';
  end if;

  select role into v_target_role from public.profiles where id = p_target_profile_id;
  if v_target_role is null then
    raise exception 'Target profile not found';
  end if;
  if v_target_role in ('admin', 'super_admin') and not public.is_super_admin() then
    raise exception 'Forbidden: only super_admin can review administrator accounts';
  end if;

  perform tsk_internal.authorize_op('profile_review', p_target_profile_id, v_caller);

  update public.profiles
  set status = p_new_status,
      status_reason = p_reason,
      approved_by = case when p_new_status = 'verified' then v_caller else approved_by end,
      approved_at = case when p_new_status = 'verified' then now() else approved_at end
  where id = p_target_profile_id;

  update public.scouts
  set verification_status = p_new_status,
      reviewed_by = v_caller,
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

  perform tsk_internal.revoke_op('profile_review', p_target_profile_id);
exception when others then
  perform tsk_internal.revoke_op('profile_review', p_target_profile_id);
  raise;
end;
$$;

revoke all on function public.admin_review_account (uuid, public.account_status, text)
from
  public,
  anon;

grant
execute on function public.admin_review_account (uuid, public.account_status, text) to authenticated;

-- 8B. Super-admin-only role & admin account management
create or replace function public.super_admin_manage_admin_role (
  p_target_profile_id uuid,
  p_new_role public.user_role,
  p_new_status public.account_status,
  p_reason text default null
) returns void language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
declare
  v_caller uuid := auth.uid();
begin
  if not public.is_super_admin() then
    raise exception 'Forbidden: verified super_admin privileges required';
  end if;
  if p_target_profile_id = v_caller and (p_new_role <> 'super_admin' or p_new_status <> 'verified') then
    raise exception 'Forbidden: super_admin cannot demote or suspend their own active account';
  end if;
  if not exists (select 1 from public.profiles where id = p_target_profile_id) then
    raise exception 'Target profile not found';
  end if;

  perform tsk_internal.authorize_op('admin_role_manage', p_target_profile_id, v_caller);

  update public.profiles
  set role = p_new_role,
      status = p_new_status,
      status_reason = p_reason,
      approved_by = case when p_new_status = 'verified' then v_caller else approved_by end,
      approved_at = case when p_new_status = 'verified' then now() else approved_at end
  where id = p_target_profile_id;

  perform public.write_audit_log(
    'Super admin role/status update',
    'profile',
    p_target_profile_id::text,
    jsonb_build_object('new_role', p_new_role, 'new_status', p_new_status, 'reason', p_reason)
  );

  perform tsk_internal.revoke_op('admin_role_manage', p_target_profile_id);
exception when others then
  perform tsk_internal.revoke_op('admin_role_manage', p_target_profile_id);
  raise;
end;
$$;

revoke all on function public.super_admin_manage_admin_role (
  uuid,
  public.user_role,
  public.account_status,
  text
)
from
  public,
  anon;

grant
execute on function public.super_admin_manage_admin_role (
  uuid,
  public.user_role,
  public.account_status,
  text
) to authenticated;

-- 8C. Narrow RPC for athlete verification (status only)
create or replace function public.admin_verify_athlete (
  p_athlete_id uuid,
  p_new_status text,
  p_reason text default null
) returns void language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: verified administrator privileges required';
  end if;
  if p_new_status not in ('pending_approval', 'verified', 'rejected', 'suspended') then
    raise exception 'Invalid verification status';
  end if;

  perform tsk_internal.authorize_op('athlete_verify', p_athlete_id, auth.uid());

  update public.athletes
  set verification_status = p_new_status,
      verified_by = case when p_new_status = 'verified' then auth.uid() else verified_by end,
      verified_at = case when p_new_status = 'verified' then now() else verified_at end
  where id = p_athlete_id;

  perform tsk_internal.revoke_op('athlete_verify', p_athlete_id);
exception when others then
  perform tsk_internal.revoke_op('athlete_verify', p_athlete_id);
  raise;
end;
$$;

revoke all on function public.admin_verify_athlete (uuid, text, text)
from
  public,
  anon;

grant
execute on function public.admin_verify_athlete (uuid, text, text) to authenticated;

-- 8D. Narrow RPC for safeguarding fields (writes athlete_safeguarding + syncs booleans)
create or replace function public.admin_update_athlete_safeguarding (
  p_athlete_id uuid,
  p_is_minor boolean,
  p_guardian_name text,
  p_guardian_phone text,
  p_guardian_consent boolean,
  p_reason text default null
) returns void language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: verified administrator privileges required';
  end if;

  perform tsk_internal.authorize_op('athlete_safeguard', p_athlete_id, auth.uid());

  insert into public.athlete_safeguarding (
    athlete_id, is_minor, guardian_name, guardian_phone, guardian_consent,
    consent_verified_at, updated_at, updated_by
  )
  values (
    p_athlete_id, p_is_minor, nullif(trim(p_guardian_name), ''), nullif(trim(p_guardian_phone), ''),
    p_guardian_consent, case when p_guardian_consent then now() else null end, now(), auth.uid()
  )
  on conflict (athlete_id) do update
    set is_minor = excluded.is_minor,
        guardian_name = excluded.guardian_name,
        guardian_phone = excluded.guardian_phone,
        guardian_consent = excluded.guardian_consent,
        consent_verified_at = case when excluded.guardian_consent then coalesce(athlete_safeguarding.consent_verified_at, now()) else null end,
        updated_at = now(),
        updated_by = auth.uid();

  update public.athletes
  set is_minor = p_is_minor,
      guardian_name = nullif(trim(p_guardian_name), ''),
      guardian_phone = nullif(trim(p_guardian_phone), ''),
      guardian_consent = p_guardian_consent
  where id = p_athlete_id;

  perform public.write_audit_log(
    'Athlete safeguarding updated',
    'athlete',
    p_athlete_id::text,
    jsonb_build_object('is_minor', p_is_minor, 'guardian_consent', p_guardian_consent, 'reason', p_reason)
  );

  perform tsk_internal.revoke_op('athlete_safeguard', p_athlete_id);
exception when others then
  perform tsk_internal.revoke_op('athlete_safeguard', p_athlete_id);
  raise;
end;
$$;

revoke all on function public.admin_update_athlete_safeguarding (uuid, boolean, text, text, boolean, text)
from
  public,
  anon;

grant
execute on function public.admin_update_athlete_safeguarding (uuid, boolean, text, text, boolean, text) to authenticated;

-- 8E. Super-admin-only athlete ownership reassignment
create or replace function public.super_admin_reassign_athlete_ownership (
  p_athlete_id uuid,
  p_new_profile_id uuid,
  p_new_scout_id uuid,
  p_reason text default null
) returns void language plpgsql security definer
set
  search_path = public,
  tsk_internal,
  pg_temp as $$
begin
  if not public.is_super_admin() then
    raise exception 'Forbidden: verified super_admin privileges required';
  end if;

  perform tsk_internal.authorize_op('athlete_reassign', p_athlete_id, auth.uid());

  update public.athletes
  set profile_id = p_new_profile_id,
      created_by_scout_id = p_new_scout_id
  where id = p_athlete_id;

  perform public.write_audit_log(
    'Athlete ownership reassigned',
    'athlete',
    p_athlete_id::text,
    jsonb_build_object('new_profile_id', p_new_profile_id, 'new_scout_id', p_new_scout_id, 'reason', p_reason)
  );

  perform tsk_internal.revoke_op('athlete_reassign', p_athlete_id);
exception when others then
  perform tsk_internal.revoke_op('athlete_reassign', p_athlete_id);
  raise;
end;
$$;

revoke all on function public.super_admin_reassign_athlete_ownership (uuid, uuid, uuid, text)
from
  public,
  anon;

grant
execute on function public.super_admin_reassign_athlete_ownership (uuid, uuid, uuid, text) to authenticated;

-- -----------------------------------------------------------------------------
-- 9. COMPLETE RLS POLICY RECONCILIATION (Drop ALL legacy & conflicting policies)
-- -----------------------------------------------------------------------------
-- PROFILES
drop policy if exists "Users view own profile or admins view all" on public.profiles;

drop policy if exists "Users insert own profile" on public.profiles;

drop policy if exists "Users update own profile (non-privilege fields) or admin updates any" on public.profiles;

drop policy if exists "profiles_select_policy" on public.profiles;

drop policy if exists "profiles_insert_self_nonprivileged" on public.profiles;

drop policy if exists "profiles_update_self_or_admin" on public.profiles;

drop policy if exists "profiles_update_self_safe" on public.profiles;

create policy "profiles_select_policy" on public.profiles for
select
  using (
    id = auth.uid ()
    or public.is_super_admin ()
    or (
      public.is_admin ()
      and role not in ('admin', 'super_admin')
    )
    or (
      visibility = 'public'
      and status = 'verified'
      and role not in ('admin', 'super_admin')
    )
  );

create policy "profiles_insert_self_nonprivileged" on public.profiles for insert
with
  check (
    id = auth.uid ()
    and role in ('athlete', 'scout', 'coach')
    and status in ('pending_email', 'pending_approval')
  );

create policy "profiles_update_self_safe" on public.profiles
for update
  using (id = auth.uid ())
with
  check (id = auth.uid ());

-- ACCOUNT STATUS HISTORY
drop policy if exists "history_select_own_or_admin" on public.account_status_history;

create policy "history_select_own_or_admin" on public.account_status_history for
select
  using (
    profile_id = auth.uid ()
    or public.is_super_admin ()
    or (
      public.is_admin ()
      and exists (
        select
          1
        from
          public.profiles p
        where
          p.id = account_status_history.profile_id
          and p.role not in ('admin', 'super_admin')
      )
    )
  );

-- SCOUTS
drop policy if exists "Scouts view own record or admins view all" on public.scouts;

drop policy if exists "Scouts insert own record" on public.scouts;

drop policy if exists "Scouts update own record or admins update any" on public.scouts;

drop policy if exists "scouts_select_own_or_admin" on public.scouts;

drop policy if exists "scouts_insert_own" on public.scouts;

drop policy if exists "scouts_update_own_or_admin" on public.scouts;

drop policy if exists "scouts_update_own_safe" on public.scouts;

create policy "scouts_select_own_or_admin" on public.scouts for
select
  using (
    id = auth.uid ()
    or public.is_admin ()
  );

create policy "scouts_insert_own" on public.scouts for insert
with
  check (
    id = auth.uid ()
    and verification_status in ('pending_email', 'pending_approval')
  );

create policy "scouts_update_own_safe" on public.scouts
for update
  using (id = auth.uid ())
with
  check (id = auth.uid ());

-- ATHLETES (NO unrestricted admin UPDATE policy; NO scout UPDATE policy!)
drop policy if exists "Public athletes visible to all; scout-only to verified scouts/admins; private to owner/admin" on public.athletes;

drop policy if exists "Verified scouts, athletes, and admins can register athletes" on public.athletes;

drop policy if exists "Owners, registering scouts, and admins can update athletes" on public.athletes;

drop policy if exists "athletes_select_visibility_verified" on public.athletes;

drop policy if exists "athletes_insert_authorized" on public.athletes;

drop policy if exists "athletes_update_owner_or_admin" on public.athletes;

drop policy if exists "athletes_update_owner_only" on public.athletes;

drop policy if exists "athletes_update_admin" on public.athletes;

create policy "athletes_select_visibility_verified" on public.athletes for
select
  using (
    profile_id = auth.uid ()
    or created_by_scout_id = auth.uid ()
    or public.is_admin ()
    or (
      verification_status = 'verified'
      and (
        is_minor = false
        or guardian_consent = true
      )
      and (
        visibility = 'public'
        or (
          visibility = 'verified_scouts_only'
          and scout_visibility_consent = true
          and public.is_verified_scout ()
        )
      )
    )
  );

create policy "athletes_insert_authorized" on public.athletes for insert
with
  check (
    public.is_admin ()
    or (
      public.is_verified_scout ()
      and created_by_scout_id = auth.uid ()
    )
    or (
      profile_id = auth.uid ()
      and exists (
        select
          1
        from
          public.profiles p
        where
          p.id = auth.uid ()
          and p.status not in ('suspended', 'rejected')
      )
    )
  );

create policy "athletes_update_owner_only" on public.athletes
for update
  using (profile_id = auth.uid ())
with
  check (profile_id = auth.uid ());

-- SCOUTING REPORTS (Strict per-scout isolation)
drop policy if exists "Scouts read own reports; admins read all" on public.scouting_reports;

drop policy if exists "Verified scouts insert own reports" on public.scouting_reports;

drop policy if exists "Scouts update/delete own reports" on public.scouting_reports;

drop policy if exists "reports_select_own_or_admin" on public.scouting_reports;

drop policy if exists "reports_insert_verified_scout" on public.scouting_reports;

drop policy if exists "reports_update_own_or_admin" on public.scouting_reports;

drop policy if exists "reports_delete_own_or_admin" on public.scouting_reports;

create policy "reports_select_own_or_admin" on public.scouting_reports for
select
  using (
    (
      scout_id = auth.uid ()
      and public.is_verified_scout ()
    )
    or public.is_admin ()
  );

create policy "reports_insert_verified_scout" on public.scouting_reports for insert
with
  check (
    (
      scout_id = auth.uid ()
      and public.is_verified_scout ()
    )
    or public.is_admin ()
  );

create policy "reports_update_own_or_admin" on public.scouting_reports
for update
  using (
    (
      scout_id = auth.uid ()
      and public.is_verified_scout ()
    )
    or public.is_admin ()
  )
with
  check (
    (
      scout_id = auth.uid ()
      and public.is_verified_scout ()
    )
    or public.is_admin ()
  );

create policy "reports_delete_own_or_admin" on public.scouting_reports for delete using (
  (
    scout_id = auth.uid ()
    and public.is_verified_scout ()
  )
  or public.is_admin ()
);

-- AUDIT LOGS
drop policy if exists "Admins read audit logs; authenticated users append" on public.audit_logs;

drop policy if exists "Authenticated users insert audit logs" on public.audit_logs;

drop policy if exists "audit_logs_select_admin_only" on public.audit_logs;

create policy "audit_logs_select_admin_only" on public.audit_logs for
select
  using (public.is_admin ());

-- -----------------------------------------------------------------------------
-- 10. STORAGE POLICIES (Complete drop of legacy + strict ownership)
-- -----------------------------------------------------------------------------
update storage.buckets
set
  public = false,
  file_size_limit = 5242880,
  allowed_mime_types = array[
    'application/pdf',
    'image/jpeg',
    'image/png',
    'image/webp'
  ]
where
  id = 'verification-docs';

drop policy if exists "Public read athlete & scout photos" on storage.objects;

drop policy if exists "Authenticated users upload photos" on storage.objects;

drop policy if exists "storage_public_read_photos" on storage.objects;

drop policy if exists "storage_private_read_verification_docs" on storage.objects;

drop policy if exists "storage_insert_own_folder" on storage.objects;

drop policy if exists "storage_update_own_folder" on storage.objects;

drop policy if exists "storage_delete_own_folder" on storage.objects;

-- Public read ONLY for athlete-photos & scout-photos
create policy "storage_public_read_photos" on storage.objects for
select
  using (bucket_id in ('athlete-photos', 'scout-photos'));

-- Private read ONLY for owner or verified admin on verification-docs
create policy "storage_private_read_verification_docs" on storage.objects for
select
  using (
    bucket_id = 'verification-docs'
    and auth.uid () is not null
    and (
      (storage.foldername (name)) [1] = auth.uid ()::text
      or public.is_admin ()
    )
  );

-- Path-scoped INSERT for all 3 buckets: strictly <auth.uid()>/...
create policy "storage_insert_own_folder" on storage.objects for insert
with
  check (
    bucket_id in (
      'athlete-photos',
      'scout-photos',
      'verification-docs'
    )
    and auth.uid () is not null
    and array_length(storage.foldername (name), 1) >= 1
    and (storage.foldername (name)) [1] = auth.uid ()::text
  );

-- Path-scoped UPDATE: strictly owner-only (USING + WITH CHECK)
create policy "storage_update_own_folder" on storage.objects
for update
  using (
    bucket_id in (
      'athlete-photos',
      'scout-photos',
      'verification-docs'
    )
    and auth.uid () is not null
    and (storage.foldername (name)) [1] = auth.uid ()::text
  )
with
  check (
    bucket_id in (
      'athlete-photos',
      'scout-photos',
      'verification-docs'
    )
    and auth.uid () is not null
    and array_length(storage.foldername (name), 1) >= 1
    and (storage.foldername (name)) [1] = auth.uid ()::text
  );

-- Path-scoped DELETE: owner-only (plus super_admin for moderation/legal cleanup)
create policy "storage_delete_own_folder" on storage.objects for delete using (
  bucket_id in (
    'athlete-photos',
    'scout-photos',
    'verification-docs'
  )
  and auth.uid () is not null
  and (
    (storage.foldername (name)) [1] = auth.uid ()::text
    or public.is_super_admin ()
  )
);

-- -----------------------------------------------------------------------------
-- 11. DIAGNOSTIC CHECK: Warn if any unexpected legacy permissive policy remains
-- -----------------------------------------------------------------------------
do $$
declare
  v_rec record;
  v_known text[] := array[
    'profiles_select_policy', 'profiles_insert_self_nonprivileged', 'profiles_update_self_safe',
    'history_select_own_or_admin',
    'scouts_select_own_or_admin', 'scouts_insert_own', 'scouts_update_own_safe',
    'athletes_select_visibility_verified', 'athletes_insert_authorized', 'athletes_update_owner_only',
    'safeguarding_select_owner_or_admin',
    'reports_select_own_or_admin', 'reports_insert_verified_scout', 'reports_update_own_or_admin', 'reports_delete_own_or_admin',
    'audit_logs_select_admin_only',
    'storage_public_read_photos', 'storage_private_read_verification_docs',
    'storage_insert_own_folder', 'storage_update_own_folder', 'storage_delete_own_folder'
  ];
begin
  for v_rec in
    select schemaname, tablename, policyname, cmd
    from pg_policies
    where (schemaname = 'public' and tablename in ('profiles', 'account_status_history', 'scouts', 'athletes', 'athlete_safeguarding', 'scouting_reports', 'audit_logs'))
       or (schemaname = 'storage' and tablename = 'objects')
  loop
    if not (v_rec.policyname = any(v_known)) then
      raise warning 'UNREVIEWED POLICY PRESENT: %.% -> "%" (%) — review for permissive OR bypass!',
        v_rec.schemaname, v_rec.tablename, v_rec.policyname, v_rec.cmd;
    end if;
  end loop;
end $$;

commit;
