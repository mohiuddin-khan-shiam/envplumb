// Demo frontend configuration showing envplumb JS/TS scanning.
// process.env.IGNORED_JS_COMMENT is ignored.

export function getClientConfig() {
  return {
    apiBaseUrl: process.env.API_BASE_URL || "https://api.example.com",
    featureFlags: JSON.parse(process.env["FEATURE_FLAGS"] || "{}"),
    appEnv: import.meta.env.APP_ENV || "dev",
  };
}
