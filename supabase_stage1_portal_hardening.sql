-- =============================================================================
-- TALENT SCOUT KENYA (TSK)
-- STAGE 1 — MINIMAL ADDITIVE PORTAL HARDENING MIGRATION
-- Target Supabase project: otckkigltoajuptzmypv
--
-- Based strictly on verified live SQL Editor outputs (Runs 1–9) and
-- user-approved decisions (2026-12-25):
--   1. Private scouting reports: scout owner + super_admin only (ordinary admin blocked)
--   2. Audit logs: hide super_admin / role-management / ownership-reassignment rows from ordinary admin
--   3. Coaches (role = 'coach'): excluded from scout.html portal access
--   4. Drop 2 confirmed legacy duplicate permissive policies (saved_athletes, notifications)
--   5. Restrict athlete-photos and scout-photos buckets (2 MB max, image MIME whitelist)
--   6. Revoke unneeded table & trigger-function grants from anon/authenticated
--   7. Add read-only public.get_my_portal_access() RPC for the 3 independent portals
--
-- Safe & idempotent: does not delete or rewrite existing user/athlete rows.
-- Review carefully before executing in Supabase SQL Editor.
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. DROP CONFIRMED LEGACY DUPLICATE PERMISSIVE POLICIES
-- -----------------------------------------------------------------------------
-- Previously bypassed is_verified_scout() on saved_athletes
DROP POLICY IF EXISTS "Scouts manage own saved athletes" ON public.saved_athletes;

-- Previously bypassed notifications_insert_admin_only on notifications
DROP POLICY IF EXISTS "Users view and update own notifications" ON public.notifications;

-- -----------------------------------------------------------------------------
-- 2. SCOUTING REPORTS: SCOUT OWNER + SUPER ADMIN ONLY
--    (Ordinary admins cannot read/edit/delete private scout report notes)
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS "reports_select_own_or_admin" ON public.scouting_reports;
DROP POLICY IF EXISTS "reports_insert_verified_scout" ON public.scouting_reports;
DROP POLICY IF EXISTS "reports_update_own_or_admin" ON public.scouting_reports;
DROP POLICY IF EXISTS "reports_delete_own_or_admin" ON public.scouting_reports;

DROP POLICY IF EXISTS "reports_select_own_or_super_admin" ON public.scouting_reports;
CREATE POLICY "reports_select_own_or_super_admin"
  ON public.scouting_reports
  FOR SELECT
  USING (
    (scout_id = auth.uid() AND public.is_verified_scout())
    OR public.is_super_admin()
  );

DROP POLICY IF EXISTS "reports_insert_verified_scout_only" ON public.scouting_reports;
CREATE POLICY "reports_insert_verified_scout_only"
  ON public.scouting_reports
  FOR INSERT
  WITH CHECK (
    (scout_id = auth.uid() AND public.is_verified_scout())
    OR public.is_super_admin()
  );

DROP POLICY IF EXISTS "reports_update_own_or_super_admin" ON public.scouting_reports;
CREATE POLICY "reports_update_own_or_super_admin"
  ON public.scouting_reports
  FOR UPDATE
  USING (
    (scout_id = auth.uid() AND public.is_verified_scout())
    OR public.is_super_admin()
  )
  WITH CHECK (
    (scout_id = auth.uid() AND public.is_verified_scout())
    OR public.is_super_admin()
  );

DROP POLICY IF EXISTS "reports_delete_own_or_super_admin" ON public.scouting_reports;
CREATE POLICY "reports_delete_own_or_super_admin"
  ON public.scouting_reports
  FOR DELETE
  USING (
    (scout_id = auth.uid() AND public.is_verified_scout())
    OR public.is_super_admin()
  );

-- -----------------------------------------------------------------------------
-- 3. AUDIT LOGS: HIDE SUPER_ADMIN & PRIVILEGE-MANAGEMENT ROWS FROM ORDINARY ADMIN
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS "audit_logs_select_admin_only" ON public.audit_logs;
DROP POLICY IF EXISTS "audit_logs_select_scoped" ON public.audit_logs;

CREATE POLICY "audit_logs_select_scoped"
  ON public.audit_logs
  FOR SELECT
  USING (
    public.is_super_admin()
    OR (
      public.is_admin()
      AND actor_role IS DISTINCT FROM 'super_admin'::public.user_role
      AND action NOT IN (
        'Super admin role/status update',
        'Athlete ownership reassigned'
      )
      AND COALESCE(metadata->>'new_role', '') NOT IN ('admin', 'super_admin')
      AND COALESCE(metadata->>'old_role', '') NOT IN ('admin', 'super_admin')
    )
  );

-- -----------------------------------------------------------------------------
-- 4. STORAGE BUCKET RESTRICTIONS (athlete-photos & scout-photos)
--    verification-docs is already private / 5 MB / pdf+jpeg+png+webp
-- -----------------------------------------------------------------------------
UPDATE storage.buckets
SET
  file_size_limit = 2097152, -- 2 MB
  allowed_mime_types = ARRAY['image/webp', 'image/jpeg', 'image/png']
WHERE id IN ('athlete-photos', 'scout-photos');

-- -----------------------------------------------------------------------------
-- 5. DEFENSE-IN-DEPTH: REVOKE UNNEEDED TABLE & TRIGGER-FUNCTION GRANTS
-- -----------------------------------------------------------------------------
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public.audit_logs FROM anon, authenticated;
REVOKE SELECT ON public.audit_logs FROM anon;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public.account_status_history FROM anon, authenticated;
REVOKE SELECT ON public.account_status_history FROM anon;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public.athlete_safeguarding FROM anon, authenticated;
REVOKE SELECT ON public.athlete_safeguarding FROM anon;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON public.athletes_public_directory FROM anon, authenticated;

REVOKE TRUNCATE, REFERENCES, TRIGGER
  ON public.profiles, public.athletes, public.scouts,
     public.scouting_reports, public.saved_athletes, public.notifications
  FROM anon, authenticated;

REVOKE DELETE ON public.profiles, public.athletes, public.scouts
  FROM anon, authenticated;

REVOKE INSERT, UPDATE, DELETE ON public.notifications FROM anon;
REVOKE INSERT, DELETE ON public.notifications FROM authenticated;

REVOKE EXECUTE ON FUNCTION public.protect_athlete_integrity() FROM public, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.protect_profile_privileges() FROM public, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.protect_scout_verification() FROM public, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.protect_scouting_report() FROM public, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.rls_auto_enable() FROM public, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.set_updated_at() FROM public, anon, authenticated;

-- -----------------------------------------------------------------------------
-- 6. CENTRAL AUTHORITATIVE PORTAL ACCESS RPC (3 Independent Portals)
--    Coaches (role = 'coach') are explicitly NOT granted scout.html access.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.get_my_portal_access()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_uid uuid := auth.uid();
  v_profile record;
  v_allowed_portal text := NULL;
  v_can_super_admin boolean := false;
  v_email_verified boolean := false;
BEGIN
  IF v_uid IS NULL THEN
    RETURN jsonb_build_object(
      'authenticated', false,
      'allowed_portal', NULL,
      'can_access_super_admin', false,
      'reason', 'Not authenticated'
    );
  END IF;

  SELECT id, full_name, email, role, status, email_verified_at
  INTO v_profile
  FROM public.profiles
  WHERE id = v_uid;

  IF NOT FOUND THEN
    RETURN jsonb_build_object(
      'authenticated', true,
      'profile_exists', false,
      'allowed_portal', NULL,
      'can_access_super_admin', false,
      'reason', 'Profile record not found'
    );
  END IF;

  v_email_verified := (v_profile.email_verified_at IS NOT NULL);

  IF v_profile.status = 'verified'::public.account_status AND v_email_verified THEN
    IF v_profile.role = 'super_admin'::public.user_role THEN
      v_allowed_portal := 'admin';
      v_can_super_admin := true;
    ELSIF v_profile.role = 'admin'::public.user_role THEN
      v_allowed_portal := 'admin';
    ELSIF v_profile.role = 'scout'::public.user_role THEN
      IF public.is_verified_scout() THEN
        v_allowed_portal := 'scout';
      END IF;
    ELSIF v_profile.role = 'athlete'::public.user_role THEN
      v_allowed_portal := 'athlete';
    -- 'coach' intentionally excluded from scout.html until Coach/Org Portal is designed
    END IF;
  ELSIF v_profile.role = 'athlete'::public.user_role
        AND v_profile.status IN ('pending_email'::public.account_status, 'pending_approval'::public.account_status) THEN
    v_allowed_portal := NULL;
  END IF;

  RETURN jsonb_build_object(
    'authenticated', true,
    'profile_exists', true,
    'user_id', v_profile.id,
    'full_name', v_profile.full_name,
    'email', v_profile.email,
    'role', v_profile.role,
    'status', v_profile.status,
    'email_verified', v_email_verified,
    'allowed_portal', v_allowed_portal,
    'can_access_super_admin', v_can_super_admin
  );
END;
$$;

REVOKE ALL ON FUNCTION public.get_my_portal_access() FROM public, anon;
GRANT EXECUTE ON FUNCTION public.get_my_portal_access() TO authenticated;

COMMIT;
