// Cloudflare Pages frontend. The Worker is the API only.
// Override at runtime with ?api=https://your-worker.workers.dev
const q = new URLSearchParams(location.search).get("api");
window.NAMES_API_BASE = q || "https://names-cloud.yk445kauod.workers.dev";
window.NAMES_CLOUD = true;
