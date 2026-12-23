// Frontend configuration
// Update SUPABASE_FUNCTION_URL with your Supabase Edge Function URL after deployment

// When deployed to Supabase, set this to your function URL like:
// https://<project-ref>.supabase.co/functions/v1/predict
// For now, we use relative URLs which work with Netlify redirects
const SUPABASE_FUNCTION_URL = process.env.REACT_APP_API_URL || '';

export const API_BASE = SUPABASE_FUNCTION_URL;

export function apiUrl(path) {
  // If API_BASE is set (Supabase), use absolute URL
  // Otherwise use relative paths (works with Netlify proxy or local dev)
  if (API_BASE) {
    // Remove leading slash from path if base URL is set
    const cleanPath = path.startsWith('/') ? path : '/' + path;
    return `${API_BASE}${cleanPath}`;
  }
  return path;
}
