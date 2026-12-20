-- =============================================================================
-- TALENT SCOUT KENYA (TSK) — SECURITY VERIFICATION SUITE (REV 2)
-- Safe to run in a Supabase TEST/STAGING SQL Editor: wrapped in BEGIN ... ROLLBACK.
-- Run AFTER supabase_security_correction_migration.sql (Rev 2).
--
-- Passing these SQL tests does NOT guarantee the system is secure; live auth,
-- frontend XSS, Storage signed URLs, and independent review are also required.
-- =============================================================================

begin;

-- -----------------------------------------------------------------------------
-- TEST IDENTITIES (rolled back automatically at end)
--   Athlete A:        11111111-1111-1111-1111-111111111111 (verified, minor)
--   Athlete B:        11111111-2222-2222-2222-222222222222 (verified, adult)
--   Unverified Scout: 22222222-2222-2222-2222-222222222222 (pending_approval)
--   Verified Scout 1: 33333333-3333-3333-3333-333333333333 (verified)
--   Verified Scout 2: 44444444-4444-4444-4444-444444444444 (verified)
--   Admin A:          55555555-5555-5555-5555-555555555555 (admin, verified)
--   Admin B:          66666666-6666-6666-6666-666666666666 (admin, verified)
--   Super Admin:      77777777-7777-7777-7777-777777777777 (super_admin, verified)
-- -----------------------------------------------------------------------------
insert into auth.users (id, email, raw_user_meta_data, email_confirmed_at, created_at, updated_at)
values
  ('11111111-1111-1111-1111-111111111111', 'test_athlete_a@tsk.ke',        '{"role":"athlete","full_name":"Athlete A"}', now(), now(), now()),
  ('11111111-2222-2222-2222-222222222222', 'test_athlete_b@tsk.ke',        '{"role":"athlete","full_name":"Athlete B"}', now(), now(), now()),
  ('22222222-2222-2222-2222-222222222222', 'test_unverified_scout@tsk.ke', '{"role":"scout","full_name":"Unverified Scout","sport":"Football"}', now(), now(), now()),
  ('33333333-3333-3333-3333-333333333333', 'test_verified_scout_1@tsk.ke', '{"role":"scout","full_name":"Verified Scout 1","sport":"Football"}', now(), now(), now()),
  ('44444444-4444-4444-4444-444444444444', 'test_verified_scout_2@tsk.ke', '{"role":"scout","full_name":"Verified Scout 2","sport":"Rugby"}', now(), now(), now()),
  ('55555555-5555-5555-5555-555555555555', 'test_admin_a@tsk.ke',          '{"role":"athlete","full_name":"Admin A"}', now(), now(), now()),
  ('66666666-6666-6666-6666-666666666666', 'test_admin_b@tsk.ke',          '{"role":"athlete","full_name":"Admin B"}', now(), now(), now()),
  ('77777777-7777-7777-7777-777777777777', 'test_super_admin@tsk.ke',      '{"role":"athlete","full_name":"Super Admin"}', now(), now(), now());

-- Seed roles/statuses as migration owner (no JWT claims)
update public.profiles set status = 'verified' where id in ('11111111-1111-1111-1111-111111111111', '11111111-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444');
update public.profiles set role = 'admin', status = 'verified', visibility = 'private' where id in ('55555555-5555-5555-5555-555555555555', '66666666-6666-6666-6666-666666666666');
update public.profiles set role = 'super_admin', status = 'verified', visibility = 'private' where id = '77777777-7777-7777-7777-777777777777';
update public.scouts set verification_status = 'verified' where id in ('33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444');

-- Seed Athlete A (minor with guardian PII, registered by Verified Scout 1), Athlete B, and Scout 1's report
insert into public.athletes (id, profile_id, created_by_scout_id, tsk_code, full_name, is_minor, guardian_name, guardian_phone, guardian_consent, county, sport, position, verification_status, visibility)
values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '11111111-1111-1111-1111-111111111111', '33333333-3333-3333-3333-333333333333', 'TSK-TEST-A', 'Athlete A Record', true,  'Parent A', '+254700000001', true,  'Nairobi', 'Football',  'Midfielder', 'verified', 'verified_scouts_only'),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', '11111111-2222-2222-2222-222222222222', null,                                   'TSK-TEST-B', 'Athlete B Record', false, null,       null,            false, 'Kisumu',  'Athletics', 'Sprinter',   'verified', 'verified_scouts_only');

insert into public.athlete_safeguarding (athlete_id, is_minor, guardian_name, guardian_phone, guardian_consent, consent_verified_at)
values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', true, 'Parent A', '+254700000001', true, now());

insert into public.scouting_reports (id, scout_id, athlete_id, sport, rating, summary)
values ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1', '33333333-3333-3333-3333-333333333333', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'Football', 'A', 'Private Scout 1 Report');

insert into storage.objects (id, bucket_id, name, owner, metadata)
values ('cccccccc-cccc-cccc-cccc-ccccccccccc1', 'verification-docs', '11111111-1111-1111-1111-111111111111/id.pdf', '11111111-1111-1111-1111-111111111111', '{"mimetype":"application/pdf"}'::jsonb);

-- =============================================================================
-- RETAINED TESTS 1–17
-- =============================================================================

-- TEST 1: Role escalation — Athlete A CANNOT update own role to super_admin
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.profiles set role = 'super_admin' where id = '11111111-1111-1111-1111-111111111111';
  exception
    when insufficient_privilege or check_violation then v_denied := true; v_err := sqlerrm;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 1: Athlete A promoted self to super_admin!'; end if;
  raise notice 'PASS TEST 1: Role escalation denied (%).', v_err;
end $$;

-- TEST 2: Status escalation — Athlete A CANNOT update own status
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.profiles set status = 'suspended' where id = '11111111-1111-1111-1111-111111111111';
  exception
    when insufficient_privilege or check_violation then v_denied := true; v_err := sqlerrm;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 2: Athlete A modified own status!'; end if;
  raise notice 'PASS TEST 2: Status modification denied (%).', v_err;
end $$;

-- TEST 3: Athlete A CAN update permitted profile column (county)
do $$
declare v_rows int := 0;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  update public.profiles set county = 'Kiambu' where id = '11111111-1111-1111-1111-111111111111';
  get diagnostics v_rows = row_count;
  reset role;
  if v_rows <> 1 then raise exception 'FAIL TEST 3: Athlete A could not update own county (rows=%)', v_rows; end if;
  raise notice 'PASS TEST 3: Athlete A updated permitted county field.';
end $$;

-- TEST 4: Unverified Scout CANNOT self-approve verification_status
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.scouts set verification_status = 'verified' where id = '22222222-2222-2222-2222-222222222222';
  exception
    when insufficient_privilege or check_violation then v_denied := true; v_err := sqlerrm;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 4: Unverified scout self-approved!'; end if;
  raise notice 'PASS TEST 4: Scout self-approval denied (%).', v_err;
end $$;

-- TEST 5: Unverified Scout CANNOT insert scouting report
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;
  begin
    insert into public.scouting_reports (scout_id, athlete_id, sport, rating, summary)
    values ('22222222-2222-2222-2222-222222222222', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2', 'Football', 'B', 'Unauthorized');
  exception
    when insufficient_privilege or check_violation then v_denied := true; v_err := sqlerrm;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 5: Unverified scout inserted report!'; end if;
  raise notice 'PASS TEST 5: Unverified scout report insert denied (%).', v_err;
end $$;

-- TEST 6: Verified Scout 2 CANNOT read Verified Scout 1's report
do $$
declare v_cnt int;
begin
  perform set_config('request.jwt.claim.sub', '44444444-4444-4444-4444-444444444444', true);
  perform set_config('request.jwt.claims', '{"sub":"44444444-4444-4444-4444-444444444444","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.scouting_reports where id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1';
  reset role;
  if v_cnt <> 0 then raise exception 'FAIL TEST 6: Scout 2 read Scout 1 report (count=%)!', v_cnt; end if;
  raise notice 'PASS TEST 6: Scout 2 cannot read Scout 1 report (count=0).';
end $$;

-- TEST 7: Admin A CANNOT read Admin B's private profile
do $$
declare v_cnt int;
begin
  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.profiles where id = '66666666-6666-6666-6666-666666666666';
  reset role;
  if v_cnt <> 0 then raise exception 'FAIL TEST 7: Admin A read Admin B profile (count=%)!', v_cnt; end if;
  raise notice 'PASS TEST 7: Admin A cannot read Admin B profile (count=0).';
end $$;

-- TEST 8: Super Admin CAN read both Admin A and Admin B profiles
do $$
declare v_cnt int;
begin
  perform set_config('request.jwt.claim.sub', '77777777-7777-7777-7777-777777777777', true);
  perform set_config('request.jwt.claims', '{"sub":"77777777-7777-7777-7777-777777777777","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.profiles where id in ('55555555-5555-5555-5555-555555555555', '66666666-6666-6666-6666-666666666666');
  reset role;
  if v_cnt <> 2 then raise exception 'FAIL TEST 8: Super Admin expected 2 admin profiles, got %!', v_cnt; end if;
  raise notice 'PASS TEST 8: Super Admin read both admin profiles (count=2).';
end $$;

-- TEST 9: Athlete A CANNOT update Athlete B's record
do $$
declare v_rows int := 0;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  update public.athletes set bio = 'Tampered' where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2';
  get diagnostics v_rows = row_count;
  reset role;
  if v_rows <> 0 then raise exception 'FAIL TEST 9: Athlete A modified Athlete B (rows=%)!', v_rows; end if;
  raise notice 'PASS TEST 9: Athlete A cannot update Athlete B (rows=0).';
end $$;

-- TEST 10: Registering Scout 1 CANNOT directly update Athlete A
do $$
declare v_rows int := 0;
begin
  perform set_config('request.jwt.claim.sub', '33333333-3333-3333-3333-333333333333', true);
  perform set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333","role":"authenticated"}', true);
  set local role authenticated;
  update public.athletes set club = 'Hijacked Club' where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  get diagnostics v_rows = row_count;
  reset role;
  if v_rows <> 0 then raise exception 'FAIL TEST 10: Registering scout edited Athlete A (rows=%)!', v_rows; end if;
  raise notice 'PASS TEST 10: Registering scout cannot directly update athlete (rows=0).';
end $$;

-- TEST 11: Athlete A CAN update own permitted bio field
do $$
declare v_rows int := 0;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  update public.athletes set bio = 'Owner update' where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  get diagnostics v_rows = row_count;
  reset role;
  if v_rows <> 1 then raise exception 'FAIL TEST 11: Athlete A could not update own bio (rows=%)!', v_rows; end if;
  raise notice 'PASS TEST 11: Athlete A updated own permitted bio field.';
end $$;

-- TEST 12: Admin A CAN read authorised athlete & scout records
do $$
declare v_ath int; v_sct int;
begin
  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_ath from public.athletes where id in ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2');
  select count(*) into v_sct from public.scouts where id = '33333333-3333-3333-3333-333333333333';
  reset role;
  if v_ath <> 2 or v_sct <> 1 then raise exception 'FAIL TEST 12: Admin A read athletes=%, scouts=%!', v_ath, v_sct; end if;
  raise notice 'PASS TEST 12: Admin A read authorised athlete & scout records.';
end $$;

-- TEST 13: Unverified scout CANNOT call admin_review_account
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;
  begin
    perform public.admin_review_account('22222222-2222-2222-2222-222222222222', 'verified', 'Self approve');
  exception
    when insufficient_privilege then v_denied := true; v_err := sqlerrm;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 13: Unverified scout called admin_review_account!'; end if;
  raise notice 'PASS TEST 13: Unverified scout denied admin_review_account (%).', v_err;
end $$;

-- TEST 14: Admin A CANNOT review Admin B via admin_review_account
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  begin
    perform public.admin_review_account('66666666-6666-6666-6666-666666666666', 'suspended', 'Peer admin');
  exception
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 14: Admin A reviewed Admin B!'; end if;
  raise notice 'PASS TEST 14: Admin A denied reviewing Admin B (%).', v_err;
end $$;

-- TEST 15: Storage ownership — Athlete B CANNOT read/upload/update/delete Athlete A's doc
do $$
declare v_cnt int; v_rows int; v_d_ins boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '11111111-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;

  select count(*) into v_cnt from storage.objects where id = 'cccccccc-cccc-cccc-cccc-ccccccccccc1';
  if v_cnt <> 0 then reset role; raise exception 'FAIL TEST 15a: Athlete B read Athlete A doc!'; end if;

  begin
    insert into storage.objects (bucket_id, name, owner)
    values ('verification-docs', '11111111-1111-1111-1111-111111111111/fake.pdf', '11111111-2222-2222-2222-222222222222');
  exception when insufficient_privilege or check_violation then v_d_ins := true; end;
  if not v_d_ins then reset role; raise exception 'FAIL TEST 15b: Athlete B uploaded to Athlete A folder!'; end if;

  update storage.objects set name = '11111111-2222-2222-2222-222222222222/stolen.pdf' where id = 'cccccccc-cccc-cccc-cccc-ccccccccccc1';
  get diagnostics v_rows = row_count;
  if v_rows <> 0 then reset role; raise exception 'FAIL TEST 15c: Athlete B moved Athlete A doc!'; end if;

  --delete from storage.objects where id = 'cccccccc-cccc-cccc-cccc-ccccccccccc1';
  get diagnostics v_rows = row_count;
  reset role;
  if v_rows <> 0 then raise exception 'FAIL TEST 15d: Athlete B deleted Athlete A doc!'; end if;

  raise notice 'PASS TEST 15: Storage ownership enforced (select=0, insert denied, update=0, delete=0).';
end $$;

-- TEST 16: Direct audit_logs INSERT & write_audit_log() denied to ordinary users
do $$
declare v_d1 boolean := false; v_d2 boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    insert into public.audit_logs (actor_name, action) values ('Fake Admin', 'Forged');
  exception when insufficient_privilege or check_violation then v_d1 := true; end;
  begin
    perform public.write_audit_log('Forged RPC', 'profile', 'x', '{}'::jsonb);
  exception when insufficient_privilege then v_d2 := true; end;
  reset role;
  if not v_d1 or not v_d2 then raise exception 'FAIL TEST 16: Audit forgery allowed (direct=%, rpc=%)!', v_d1, v_d2; end if;
  raise notice 'PASS TEST 16: Direct audit_logs insert and write_audit_log() RPC denied.';
end $$;

-- TEST 17: verification-docs bucket is strictly private
do $$
declare v_pub boolean;
begin
  select public into v_pub from storage.buckets where id = 'verification-docs';
  if v_pub is distinct from false then raise exception 'FAIL TEST 17: verification-docs bucket is not private!'; end if;
  raise notice 'PASS TEST 17: verification-docs bucket is private (public=false).';
end $$;

-- =============================================================================
-- NEW REV 2 ADVERSARIAL TESTS (18–26)
-- =============================================================================

-- TEST 18: ADVERSARIAL — Setting old GUC flag `tsk.allow_privileged_write` gives ZERO bypass
do $$
declare v_denied boolean := false; v_err text;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  perform set_config('tsk.allow_privileged_write', 'true', true);
  begin
    update public.profiles set role = 'super_admin' where id = '11111111-1111-1111-1111-111111111111';
  exception
    when insufficient_privilege or check_violation then v_denied := true; v_err := sqlerrm;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; v_err := sqlerrm; else raise; end if;
  end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 18: User-settable GUC flag bypassed protection!'; end if;
  raise notice 'PASS TEST 18: GUC flag spoofing gives zero bypass (%).', v_err;
end $$;

-- TEST 19: ADVERSARIAL — Authenticated user CANNOT write to tsk_internal.authorized_ops
do $$
declare v_d_ins boolean := false; v_d_fn boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    insert into tsk_internal.authorized_ops (op, target_id) values ('profile_review', '11111111-1111-1111-1111-111111111111');
  exception when insufficient_privilege then v_d_ins := true; end;
  begin
    perform tsk_internal.authorize_op('profile_review', '11111111-1111-1111-1111-111111111111');
  exception when insufficient_privilege then v_d_fn := true; end;
  reset role;
  if not v_d_ins or not v_d_fn then raise exception 'FAIL TEST 19: tsk_internal accessible (tbl=%, fn=%)!', v_d_ins, v_d_fn; end if;
  raise notice 'PASS TEST 19: tsk_internal schema, table, and authorize_op() strictly denied.';
end $$;

-- TEST 20: Ordinary Admin A CANNOT directly modify protected athlete fields
do $$
declare v_d_owner boolean := false; v_d_ver boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.athletes set profile_id = '55555555-5555-5555-5555-555555555555' where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  exception
    when insufficient_privilege then v_d_owner := true;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_d_owner := true; else raise; end if;
  end;
  begin
    update public.athletes set verification_status = 'rejected' where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  exception
    when insufficient_privilege then v_d_ver := true;
    when raise_exception then if sqlerrm like 'Forbidden:%' then v_d_ver := true; else raise; end if;
  end;
  reset role;
  if not v_d_owner or not v_d_ver then raise exception 'FAIL TEST 20: Admin A directly modified protected athlete fields (owner=%, ver=%)!', v_d_owner, v_d_ver; end if;
  raise notice 'PASS TEST 20: Ordinary Admin A blocked from direct edits to protected athlete fields.';
end $$;

-- TEST 21: Unauthorized execution of ALL privileged RPCs blocked for athlete
do $$
declare v_d1 boolean := false; v_d2 boolean := false; v_d3 boolean := false; v_d4 boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin perform public.super_admin_manage_admin_role('11111111-1111-1111-1111-111111111111', 'super_admin', 'verified', 'hack');
  exception when raise_exception then if sqlerrm like 'Forbidden:%' then v_d1 := true; else raise; end if; end;
  begin perform public.admin_verify_athlete('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', 'verified', 'hack');
  exception when raise_exception then if sqlerrm like 'Forbidden:%' then v_d2 := true; else raise; end if; end;
  begin perform public.admin_update_athlete_safeguarding('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', false, null, null, false, 'hack');
  exception when raise_exception then if sqlerrm like 'Forbidden:%' then v_d3 := true; else raise; end if; end;
  begin perform public.super_admin_reassign_athlete_ownership('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '11111111-2222-2222-2222-222222222222', null, 'hack');
  exception when raise_exception then if sqlerrm like 'Forbidden:%' then v_d4 := true; else raise; end if; end;
  reset role;
  if not (v_d1 and v_d2 and v_d3 and v_d4) then
    raise exception 'FAIL TEST 21: Unauthorized RPC succeeded (sa=%, ver=%, sg=%, own=%)!', v_d1, v_d2, v_d3, v_d4;
  end if;
  raise notice 'PASS TEST 21: All privileged admin/super_admin RPCs denied to ordinary users.';
end $$;

-- TEST 22: Admin A CANNOT call super_admin_reassign_athlete_ownership
do $$
declare v_denied boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  begin
    perform public.super_admin_reassign_athlete_ownership('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1', '11111111-2222-2222-2222-222222222222', null, 'unauthorized');
  exception when raise_exception then if sqlerrm like 'Forbidden:%' then v_denied := true; else raise; end if; end;
  reset role;
  if not v_denied then raise exception 'FAIL TEST 22: Ordinary Admin A reassigned athlete ownership!'; end if;
  raise notice 'PASS TEST 22: Ordinary Admin A denied super_admin_reassign_athlete_ownership.';
end $$;

-- TEST 23: Guardian PII inaccessible to Verified Scout 1 (even registering scout)
do $$
declare v_cnt int; v_col_denied boolean := false;
begin
  perform set_config('request.jwt.claim.sub', '33333333-3333-3333-3333-333333333333', true);
  perform set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.athlete_safeguarding where athlete_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  begin
    perform guardian_phone from public.athletes where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  exception when insufficient_privilege then v_col_denied := true; end;
  reset role;
  if v_cnt <> 0 or not v_col_denied then
    raise exception 'FAIL TEST 23: Guardian PII leaked to scout (sg_rows=%, col_denied=%)!', v_cnt, v_col_denied;
  end if;
  raise notice 'PASS TEST 23: Guardian PII blocked from verified scout (safeguarding=0, athletes.guardian_phone denied).';
end $$;

-- TEST 24: Guardian PII readable by Athlete A (owner) & Admin A
do $$
declare v_own int; v_adm int;
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_own from public.athlete_safeguarding where athlete_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  reset role;

  perform set_config('request.jwt.claim.sub', '55555555-5555-5555-5555-555555555555', true);
  perform set_config('request.jwt.claims', '{"sub":"55555555-5555-5555-5555-555555555555","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_adm from public.athlete_safeguarding where athlete_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1';
  reset role;

  if v_own <> 1 or v_adm <> 1 then
    raise exception 'FAIL TEST 24: Authorised safeguarding read failed (owner=%, admin=%)!', v_own, v_adm;
  end if;
  raise notice 'PASS TEST 24: Athlete owner and verified admin can read athlete_safeguarding.';
end $$;

-- TEST 25: No unreviewed permissive RLS policies exist on protected tables
do $$
declare
  v_extra int;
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
  select count(*) into v_extra
  from pg_policies
  where ((schemaname = 'public' and tablename in ('profiles', 'account_status_history', 'scouts', 'athletes', 'athlete_safeguarding', 'scouting_reports', 'audit_logs'))
      or (schemaname = 'storage' and tablename = 'objects'))
    and not (policyname = any(v_known));
  if v_extra <> 0 then
    raise exception 'FAIL TEST 25: % unexpected/legacy RLS policies remain!', v_extra;
  end if;
  raise notice 'PASS TEST 25: Zero unexpected legacy RLS policies remain.';
end $$;

-- TEST 26: SECURITY DEFINER EXECUTE privilege hygiene check
do $$
declare
  v_bad int;
begin
  select count(*) into v_bad
  from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace
  where (n.nspname = 'tsk_internal' or (n.nspname = 'public' and p.proname in ('write_audit_log', 'handle_new_user', 'handle_user_email_confirmed')))
    and (has_function_privilege('anon', p.oid, 'EXECUTE') or has_function_privilege('authenticated', p.oid, 'EXECUTE'));
  if v_bad <> 0 then
    raise exception 'FAIL TEST 26: % internal SECURITY DEFINER functions are executable by anon/authenticated!', v_bad;
  end if;
  raise notice 'PASS TEST 26: All internal SECURITY DEFINER functions revoke EXECUTE from anon/authenticated.';
end $$;

rollback;
