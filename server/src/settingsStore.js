import { readDb, updateDb } from './localDb.js';

const defaultSettings = {
  preferredTheme: 'light',
  emailNotifications: true,
  smsAlerts: false,
  timezone: 'Asia/Kolkata',
  dashboardDensity: 'comfortable'
};

function sanitizeString(value, maxLength) {
  const normalized = String(value || '').trim();
  return normalized.slice(0, maxLength);
}

function sanitizeSettings(input = {}) {
  const next = {};

  if (input.preferredTheme !== undefined) {
    const theme = String(input.preferredTheme).trim().toLowerCase();
    if (!['light', 'dark'].includes(theme)) {
      throw new Error('preferredTheme must be either light or dark');
    }
    next.preferredTheme = theme;
  }

  if (input.emailNotifications !== undefined) {
    next.emailNotifications = Boolean(input.emailNotifications);
  }

  if (input.smsAlerts !== undefined) {
    next.smsAlerts = Boolean(input.smsAlerts);
  }

  if (input.timezone !== undefined) {
    const timezone = sanitizeString(input.timezone, 64);
    if (!timezone) {
      throw new Error('timezone is required');
    }
    next.timezone = timezone;
  }

  if (input.dashboardDensity !== undefined) {
    const density = String(input.dashboardDensity).trim().toLowerCase();
    if (!['comfortable', 'compact'].includes(density)) {
      throw new Error('dashboardDensity must be comfortable or compact');
    }
    next.dashboardDensity = density;
  }

  return next;
}

export function getUserSettings(userSub) {
  if (!userSub) {
    throw new Error('userSub is required');
  }

  const db = readDb();
  const current = db.settings?.[userSub] || {};
  return {
    ...defaultSettings,
    ...current
  };
}

export function saveUserSettings(userSub, input) {
  if (!userSub) {
    throw new Error('userSub is required');
  }

  const patch = sanitizeSettings(input);
  let saved = null;

  updateDb((db) => {
    const existing = db.settings?.[userSub] || defaultSettings;
    const next = {
      ...defaultSettings,
      ...existing,
      ...patch,
      updatedAt: new Date().toISOString()
    };

    db.settings = db.settings || {};
    db.settings[userSub] = next;
    saved = next;
    return db;
  });

  return saved;
}
