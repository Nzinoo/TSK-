// TSK Fail-Closed Authoritative Portal Guard
// Never trusts localStorage, URL parameters, or UI flags as authorization.
// Always calls public.get_my_portal_access() directly on Supabase PostgreSQL.
import { TSK_CONFIG } from './config.js';
import { getSupabase } from './supabase.js';
import { esc } from './sanitize.js';

export function portalLabel(portal) {
  if (portal === 'athlete') return 'Athlete Portal';
  if (portal === 'scout') return 'Scout Portal';
  if (portal === 'admin') return 'Admin Portal';
  return 'TSK Portal';
}

export async function fetchPortalAccess() {
  const sb = getSupabase();
  const { data: { session }, error: sessErr } = await sb.auth.getSession();
  if (sessErr) throw sessErr;
  if (!session) {
    return { authenticated: false, session: null, access: null };
  }
  const { data, error } = await sb.rpc('get_my_portal_access');
  if (error) throw error;
  return { authenticated: true, session, access: data };
}

function renderBlockedScreen(mountEl, title, message, actionsHtml) {
  if (!mountEl) return;
  mountEl.innerHTML = `
    <div class="min-h-screen bg-[#07110e] text-white flex items-center justify-center p-4">
      <div class="max-w-md w-full bg-[#0d1d18] border border-emerald-500/30 rounded-2xl p-7 shadow-2xl text-center space-y-4">
        <div class="w-12 h-12 rounded-2xl bg-amber-500/15 border border-amber-400/30 text-amber-300 mx-auto flex items-center justify-center text-xl font-black">!</div>
        <h1 class="text-xl font-black tracking-tight">${esc(title)}</h1>
        <p class="text-sm text-emerald-100/80 leading-relaxed">${esc(message)}</p>
        <div class="flex flex-wrap items-center justify-center gap-2.5 pt-2">${actionsHtml}</div>
      </div>
    </div>`;
}

export async function requirePortal(expectedPortal, mountEl) {
  const sb = getSupabase();
  try {
    const { authenticated, session, access } = await fetchPortalAccess();
    if (!authenticated || !access || !access.authenticated) {
      window.location.replace(`${TSK_CONFIG.PORTALS.login}?portal=${encodeURIComponent(expectedPortal)}`);
      return null;
    }

    if (!access.profile_exists) {
      renderBlockedScreen(
        mountEl,
        'Profile Not Found',
        'Your authentication account exists, but no matching TSK profile record was found. Please contact a TSK administrator.',
        `<button id="tskGuardSignOut" class="px-4 py-2 rounded-xl bg-white/10 hover:bg-white/20 text-xs font-bold">Sign Out</button>`
      );
      document.getElementById('tskGuardSignOut')?.addEventListener('click', async () => {
        await sb.auth.signOut();
        window.location.href = TSK_CONFIG.PORTALS.login;
      });
      return null;
    }

    if (access.allowed_portal !== expectedPortal) {
      let title = `Access Denied — ${portalLabel(expectedPortal)}`;
      let msg = `Your account (role: ${access.role}, status: ${access.status}) is not authorized to enter the ${portalLabel(expectedPortal)}.`;
      if (access.status === 'pending_email' || !access.email_verified) {
        title = 'Email Verification Required';
        msg = 'Please confirm your email address using the link sent to your inbox before accessing your TSK portal.';
      } else if (access.status === 'pending_approval') {
        title = 'Account Awaiting Approval';
        msg = `Your ${access.role} account is currently under administrator review. You will gain portal access once verified.`;
      } else if (access.status === 'suspended' || access.status === 'rejected') {
        title = `Account ${access.status === 'suspended' ? 'Suspended' : 'Not Approved'}`;
        msg = `Your account status is "${access.status}". Please contact Talent Scout Kenya administration for assistance.`;
      } else if (access.role === 'coach' && expectedPortal === 'scout') {
        title = 'Coach Portal Coming Soon';
        msg = 'Coach accounts are intentionally kept separate from Scout Portal access until the dedicated Coach & Organization Portal is launched.';
      }

      const redirectBtn = access.allowed_portal
        ? `<a href="${TSK_CONFIG.PORTALS[access.allowed_portal]}" class="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold">Go to ${esc(portalLabel(access.allowed_portal))}</a>`
        : '';

      renderBlockedScreen(
        mountEl,
        title,
        msg,
        `${redirectBtn}
         <a href="${TSK_CONFIG.PORTALS.home}" class="px-4 py-2 rounded-xl bg-white/10 hover:bg-white/20 text-xs font-bold">Public Site</a>
         <button id="tskGuardSignOut" class="px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 text-xs font-bold border border-rose-400/30">Sign Out</button>`
      );
      document.getElementById('tskGuardSignOut')?.addEventListener('click', async () => {
        await sb.auth.signOut();
        window.location.href = `${TSK_CONFIG.PORTALS.login}?portal=${encodeURIComponent(expectedPortal)}`;
      });
      return null;
    }

    return { sb, session, access };
  } catch (err) {
    renderBlockedScreen(
      mountEl,
      'Authorization Check Failed',
      err?.message || 'Unable to verify your portal permissions against the database. Please try again.',
      `<a href="${TSK_CONFIG.PORTALS.login}?portal=${encodeURIComponent(expectedPortal)}" class="px-4 py-2 rounded-xl bg-emerald-600 text-white text-xs font-bold">Return to Login</a>`
    );
    return null;
  }
}

export async function signOutToLogin(portal = '') {
  const sb = getSupabase();
  await sb.auth.signOut();
  const suffix = portal ? `?portal=${encodeURIComponent(portal)}` : '';
  window.location.href = `${TSK_CONFIG.PORTALS.login}${suffix}`;
}
