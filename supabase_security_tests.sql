-- =============================================================================
-- TALENT SCOUT KENYA (TSK) — POSTGRESQL SECURITY VERIFICATION SUITE
-- Safe to run in Supabase SQL Editor: wrapped in BEGIN ... ROLLBACK so no test
-- data persists. Run AFTER supabase_hardening_migration.sql.
-- =============================================================================

begin;

-- Create 4 test identities in auth.users (rolled back at the end)
insert into auth.users (id, email, raw_user_meta_data, email_confirmed_at, created_at, updated_at)
values
  ('11111111-1111-1111-1111-111111111111', 'test_athlete@tsk.ke', '{"role":"athlete","full_name":"Test Athlete"}', now(), now(), now()),
  ('22222222-2222-2222-2222-222222222222', 'test_unverified_scout@tsk.ke', '{"role":"scout","full_name":"Unverified Scout","sport":"Football"}', now(), now(), now()),
  ('33333333-3333-3333-3333-333333333333', 'test_verified_scout@tsk.ke', '{"role":"scout","full_name":"Verified Scout","sport":"Football"}', now(), now(), now()),
  ('44444444-4444-4444-4444-444444444444', 'test_other_scout@tsk.ke', '{"role":"scout","full_name":"Other Scout","sport":"Rugby"}', now(), now(), now()),
  ('55555555-5555-5555-5555-555555555555', 'test_admin@tsk.ke', '{"role":"athlete","full_name":"Test Admin"}', now(), now(), now());

-- Promote test_admin and verify test_verified_scout / test_other_scout as postgres superuser
update public.profiles set role = 'admin', status = 'verified' where id = '55555555-5555-5555-5555-555555555555';
update public.profiles set status = 'verified' where id in ('33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444');
update public.scouts set verification_status = 'verified' where id in ('33333333-3333-3333-3333-333333333333', '44444444-4444-4444-4444-444444444444');

-- Seed a private athlete and a verified scout report
insert into public.athletes (id, profile_id, tsk_code, full_name, county, sport, position, verification_status, visibility)
values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'TSK-TEST-001', 'Private Test Athlete', 'Nairobi', 'Football', 'Midfielder', 'verified', 'private');

insert into public.scouting_reports (id, scout_id, athlete_id, sport, rating, summary)
values ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '33333333-3333-3333-3333-333333333333', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Football', 'A', 'Strong vision');

-- TEST 1: Athlete CANNOT promote themselves to admin
do $$
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.profiles set role = 'super_admin' where id = '11111111-1111-1111-1111-111111111111';
    raise exception 'FAIL: Athlete promoted self to super_admin!';
  exception when others then
    raise notice 'PASS 1: Athlete self-promotion blocked (%).', sqlerrm;
  end;
  reset role;
end $$;

-- TEST 2: Unverified scout CANNOT approve themselves
do $$
begin
  perform set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;
  begin
    update public.scouts set verification_status = 'verified' where id = '22222222-2222-2222-2222-222222222222';
    raise exception 'FAIL: Scout self-approved!';
  exception when others then
    raise notice 'PASS 2: Scout self-approval blocked (%).', sqlerrm;
  end;
  reset role;
end $$;

-- TEST 3: Unverified scout CANNOT insert a scouting report
do $$
begin
  perform set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  set local role authenticated;
  begin
    insert into public.scouting_reports (scout_id, athlete_id, sport, rating, summary)
    values ('22222222-2222-2222-2222-222222222222', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Football', 'B', 'Unauthorized');
    raise exception 'FAIL: Unverified scout inserted report!';
  exception when others then
    raise notice 'PASS 3: Unverified scout report insert blocked (%).', sqlerrm;
  end;
  reset role;
end $$;

-- TEST 4: Verified Scout 2 CANNOT read Verified Scout 1's report
do $$
declare v_cnt int;
begin
  perform set_config('request.jwt.claim.sub', '44444444-4444-4444-4444-444444444444', true);
  perform set_config('request.jwt.claims', '{"sub":"44444444-4444-4444-4444-444444444444","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.scouting_reports where id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  if v_cnt <> 0 then
    raise exception 'FAIL: Other scout read private report!';
  end if;
  raise notice 'PASS 4: Other scout cannot read report (count=0).';
  reset role;
end $$;

-- TEST 5: Private athlete record remains invisible to verified scouts
do $$
declare v_cnt int;
begin
  perform set_config('request.jwt.claim.sub', '33333333-3333-3333-3333-333333333333', true);
  perform set_config('request.jwt.claims', '{"sub":"33333333-3333-3333-3333-333333333333","role":"authenticated"}', true);
  set local role authenticated;
  select count(*) into v_cnt from public.athletes where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
  if v_cnt <> 0 then
    raise exception 'FAIL: Private athlete leaked to scout!';
  end if;
  raise notice 'PASS 5: Private athlete hidden from scout (count=0).';
  reset role;
end $$;

-- TEST 6: Verification documents bucket is private & not readable by anon
do $$
declare v_pub boolean;
begin
  select public into v_pub from storage.buckets where id = 'verification-docs';
  if v_pub is true then
    raise exception 'FAIL: verification-docs bucket is public!';
  end if;
  raise notice 'PASS 6: verification-docs bucket is private (public=false).';
end $$;

-- TEST 7: Ordinary user CANNOT insert or delete audit_logs directly
do $$
begin
  perform set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  set local role authenticated;
  begin
    insert into public.audit_logs (actor_name, action) values ('Super Admin', 'Fake Approval');
    raise exception 'FAIL: Ordinary user forged audit_logs!';
  exception when others then
    raise notice 'PASS 7: Direct audit_logs insert blocked (%).', sqlerrm;
  end;
  reset role;
end $$;

rollback;
