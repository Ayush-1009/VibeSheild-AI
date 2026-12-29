// Vulnerable: Supabase service_role key referenced directly in client-side code.
const SUPABASE_URL = "https://example.supabase.co";
const SUPABASE_SERVICE_ROLE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.FAKE_SYNTHETIC_ROLE_PAYLOAD.SIGNATURE";

export async function listAllProfiles() {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/profiles`, {
    headers: { apikey: SUPABASE_SERVICE_ROLE_KEY },
  });
  return res.json();
}
