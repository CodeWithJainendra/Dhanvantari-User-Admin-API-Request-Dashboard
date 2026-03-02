export const initialDb = {
  users: {},
  sessions: {},
  settings: {},
  apiAccess: {},
  apiAccessRequests: {},
  aadhaarOtpChallenges: {},
  aadhaarVerifications: {},
  faceAuthSessions: {},
  oidcClients: {},
  oidcAuthCodes: {},
  oidcParRequests: {},
  oidcAccessTokens: {},
  oidcRefreshTokens: {},
  oidcConsents: {},
  oidcSigningKeys: [],
  oidcActiveSigningKid: null
};

export function normalizeDb(parsed = {}) {
  return {
    users: parsed.users || {},
    sessions: parsed.sessions || {},
    settings: parsed.settings || {},
    apiAccess: parsed.apiAccess || {},
    apiAccessRequests: parsed.apiAccessRequests || {},
    aadhaarOtpChallenges: parsed.aadhaarOtpChallenges || {},
    aadhaarVerifications: parsed.aadhaarVerifications || {},
    faceAuthSessions: parsed.faceAuthSessions || {},
    oidcClients: parsed.oidcClients || {},
    oidcAuthCodes: parsed.oidcAuthCodes || {},
    oidcParRequests: parsed.oidcParRequests || {},
    oidcAccessTokens: parsed.oidcAccessTokens || {},
    oidcRefreshTokens: parsed.oidcRefreshTokens || {},
    oidcConsents: parsed.oidcConsents || {},
    oidcSigningKeys: Array.isArray(parsed.oidcSigningKeys) ? parsed.oidcSigningKeys : [],
    oidcActiveSigningKid: parsed.oidcActiveSigningKid || null
  };
}
