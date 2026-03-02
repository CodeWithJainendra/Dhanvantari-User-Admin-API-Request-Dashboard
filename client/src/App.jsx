import { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { apiFetch } from './api';

const signupDefaults = {
  name: '',
  email: '',
  phone: '',
  city: '',
  password: '',
  aadhaar: ''
};
const userLoginDefaults = { email: '', password: '' };
const adminLoginDefaults = { username: '', password: '' };

const authPathToTab = {
  '/signin': 'user-login',
  '/signup': 'signup',
  '/admin-login': 'admin-login'
};

const tabToAuthPath = {
  'user-login': '/signin',
  signup: '/signup',
  'admin-login': '/admin-login'
};

const settingsDefaults = {
  preferredTheme: 'light',
  emailNotifications: true,
  smsAlerts: false,
  timezone: 'Asia/Kolkata',
  dashboardDensity: 'comfortable'
};

function isAuthPath(pathname) {
  return Object.prototype.hasOwnProperty.call(authPathToTab, pathname);
}

function App() {
  const [tab, setTab] = useState(authPathToTab[window.location.pathname] || 'user-login');
  const [appPath, setAppPath] = useState(window.location.pathname);

  const [me, setMe] = useState(null);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const [signupForm, setSignupForm] = useState(signupDefaults);
  const [userForm, setUserForm] = useState(userLoginDefaults);
  const [adminForm, setAdminForm] = useState(adminLoginDefaults);
  const [aadhaarChallengeId, setAadhaarChallengeId] = useState('');
  const [aadhaarVerificationToken, setAadhaarVerificationToken] = useState('');
  const [aadhaarMasked, setAadhaarMasked] = useState('');
  const [aadhaarOtpSending, setAadhaarOtpSending] = useState(false);
  const [aadhaarOtpVerifying, setAadhaarOtpVerifying] = useState(false);
  const [emailCheckBusy, setEmailCheckBusy] = useState(false);
  const [signupStep, setSignupStep] = useState('details');
  const [otpDigits, setOtpDigits] = useState(['', '', '', '', '', '']);
  const otpInputRefs = useRef([]);
  const [faceHandoff, setFaceHandoff] = useState(null);
  const [faceHandoffBusy, setFaceHandoffBusy] = useState(false);
  const [faceCompleteBusy, setFaceCompleteBusy] = useState(false);
  const [faceQrDataUrl, setFaceQrDataUrl] = useState('');
  const [faceQrError, setFaceQrError] = useState('');
  const [faceTimeLeftMs, setFaceTimeLeftMs] = useState(0);
  const faceAutoCompletedSessionRef = useRef('');

  const [adminStats, setAdminStats] = useState(null);
  const [adminUsers, setAdminUsers] = useState([]);
  const [showAllUsers, setShowAllUsers] = useState(false);
  const [pendingSignup, setPendingSignup] = useState(null);

  const [theme, setTheme] = useState(localStorage.getItem('dashboard-theme') || 'light');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const [settingsForm, setSettingsForm] = useState(settingsDefaults);
  const [settingsLoading, setSettingsLoading] = useState(false);

  const [apiCatalog, setApiCatalog] = useState([]);
  const [apiDocsLoading, setApiDocsLoading] = useState(false);
  const [selectedApiKeys, setSelectedApiKeys] = useState([]);
  const [requestNote, setRequestNote] = useState('');
  const [myRequests, setMyRequests] = useState([]);
  const [adminRequests, setAdminRequests] = useState([]);
  const [requestActionId, setRequestActionId] = useState('');
  const [adminAccessProfiles, setAdminAccessProfiles] = useState([]);
  const [selectedAccessUser, setSelectedAccessUser] = useState(null);
  const [selectedAccessUserLoading, setSelectedAccessUserLoading] = useState(false);
  const [revokeBusyKey, setRevokeBusyKey] = useState('');
  const [expandUserDetails, setExpandUserDetails] = useState(false);

  const isAdmin = me?.role === 'admin';

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('dashboard-theme', theme);
    setSettingsForm((prev) => (
      prev.preferredTheme === theme
        ? prev
        : { ...prev, preferredTheme: theme }
    ));
  }, [theme]);

  async function persistThemePreference(nextTheme) {
    if (!me) return;

    try {
      await apiFetch('/api/user/settings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ preferredTheme: nextTheme })
      });
    } catch {
      // Keep local theme even if persistence fails.
    }
  }

  function applyTheme(nextTheme, { persist = false } = {}) {
    if (!['light', 'dark'].includes(nextTheme)) return;
    setTheme(nextTheme);
    if (persist && me) {
      persistThemePreference(nextTheme);
    }
  }

  const toggleTheme = () => {
    const next = theme === 'light' ? 'dark' : 'light';
    applyTheme(next, { persist: true });
  };

  function clearAlerts() {
    setMessage('');
    setError('');
  }

  function resetSignupFlow() {
    setSignupStep('details');
    setOtpDigits(['', '', '', '', '', '']);
    setAadhaarChallengeId('');
    setAadhaarVerificationToken('');
    setAadhaarMasked('');
    setFaceHandoff(null);
    setFaceHandoffBusy(false);
    setFaceCompleteBusy(false);
    setFaceQrDataUrl('');
    setFaceQrError('');
  }

  function navigate(path) {
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
    setAppPath(path);
  }

  function setAuthTab(nextTab) {
    setTab(nextTab);
    const nextPath = tabToAuthPath[nextTab] || '/signin';
    navigate(nextPath);
    if (nextTab !== 'signup') {
      resetSignupFlow();
    }
  }

  useEffect(() => {
    async function init() {
      setLoading(true);
      try {
        const response = await apiFetch('/auth/me');
        const data = await response.json();
        setMe(data.authenticated ? data.user : null);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }

    init();
  }, []);

  useEffect(() => {
    function onPopState() {
      const path = window.location.pathname;
      setAppPath(path);
      if (isAuthPath(path)) {
        setTab(authPathToTab[path]);
      }
    }

    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (window.location.pathname === '/') {
      setAuthTab('user-login');
    }
  }, []);

  useEffect(() => {
    if (!me) return;
    if (isAuthPath(appPath) || appPath === '/') {
      navigate('/dashboard');
    }
  }, [me?.sub]);

  useEffect(() => {
    if (!me) return;
    syncThemeFromServer();
  }, [me?.sub]);

  useEffect(() => {
    if (!me || !isAdmin) return;
    if (appPath !== '/dashboard') return;
    loadAdminPanel();
    loadAdminRequests();
    loadAdminAccessProfiles();
  }, [me?.sub, isAdmin, appPath]);

  useEffect(() => {
    if (!me || appPath !== '/settings') return;
    loadSettings();
  }, [me?.sub, appPath]);

  useEffect(() => {
    if (!me) return;
    const shouldLoadDocs = appPath === '/request-access' || appPath === '/admin/functionality';
    if (!shouldLoadDocs) return;

    loadApiCatalog();

    if (isAdmin) {
      loadAdminRequests();
      loadAdminAccessProfiles();
    } else {
      loadMyRequests();
    }
  }, [me?.sub, appPath, isAdmin]);

  useEffect(() => {
    if (!me || !isAdmin || appPath !== '/admin/functionality') return undefined;

    const timer = setInterval(() => {
      loadAdminRequests();
    }, 5000);

    return () => clearInterval(timer);
  }, [me?.sub, isAdmin, appPath]);

  useEffect(() => {
    if (!expandUserDetails) return undefined;

    function onKeyDown(event) {
      if (event.key === 'Escape') {
        setExpandUserDetails(false);
      }
    }

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [expandUserDetails]);

  useEffect(() => {
    if (!faceHandoff || faceHandoff.status !== 'pending') return undefined;

    const timer = setInterval(() => {
      pollFaceHandoffStatus(faceHandoff.sessionId, faceHandoff.webToken);
    }, 2500);

    return () => clearInterval(timer);
  }, [faceHandoff?.sessionId, faceHandoff?.status, faceHandoff?.webToken]);

  useEffect(() => {
    if (!faceHandoff?.expiresAt || faceHandoff.status !== 'pending') {
      setFaceTimeLeftMs(0);
      return undefined;
    }

    const tick = () => {
      const ms = Math.max(0, new Date(faceHandoff.expiresAt).getTime() - Date.now());
      setFaceTimeLeftMs(ms);
    };

    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [faceHandoff?.expiresAt, faceHandoff?.status]);

  useEffect(() => {
    if (!faceHandoff?.sessionId || faceHandoff.status !== 'completed') return;
    if (faceAutoCompletedSessionRef.current === faceHandoff.sessionId) return;

    faceAutoCompletedSessionRef.current = faceHandoff.sessionId;
    onCompleteFaceHandoff();
  }, [faceHandoff?.sessionId, faceHandoff?.status]);

  useEffect(() => {
    async function generateFaceQr() {
      const qrValue = faceHandoff?.handoffUrl || faceHandoff?.deepLink || '';
      if (!qrValue) {
        setFaceQrDataUrl('');
        setFaceQrError('');
        return;
      }
      try {
        const dataUrl = await QRCode.toDataURL(qrValue, {
          width: 220,
          margin: 1
        });
        setFaceQrDataUrl(dataUrl);
        setFaceQrError('');
      } catch {
        setFaceQrDataUrl('');
        setFaceQrError('Unable to generate QR. Use Open App button/deep link.');
      }
    }

    generateFaceQr();
  }, [faceHandoff?.handoffUrl, faceHandoff?.deepLink]);

  async function onUserLogin(event) {
    event.preventDefault();
    clearAlerts();
    try {
      const response = await apiFetch('/auth/oidc/login/password', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          login: String(userForm.email || '').trim(),
          password: String(userForm.password || '')
        })
      });
      const data = await response.json();
      if (!data?.authorizeUrl) {
        throw new Error('OIDC authorize URL missing');
      }
      window.location.assign(data.authorizeUrl);
    } catch (err) {
      setError(err.message);
    }
  }

  async function onAdminLogin(event) {
    event.preventDefault();
    clearAlerts();

    try {
      const response = await apiFetch('/auth/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(adminForm)
      });
      const data = await response.json();
      setMe(data.user);
      setMessage('Admin signed in.');
      navigate('/dashboard');
    } catch (err) {
      setError(err.message);
    }
  }

  async function onSignup(event) {
    event.preventDefault();
    clearAlerts();

    if (!aadhaarVerificationToken) {
      setError('Please complete Aadhaar OTP verification before creating account.');
      return;
    }

    try {
      const response = await apiFetch('/auth/user/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          name: signupForm.name,
          email: signupForm.email,
          phone: signupForm.phone,
          city: signupForm.city,
          password: signupForm.password,
          aadhaarVerificationToken
        })
      });
      const data = await response.json();
      setPendingSignup(data.user || null);
      setSignupForm(signupDefaults);
      resetSignupFlow();
      if (data.authenticated) {
        setMe(data.user || null);
        navigate('/dashboard');
        setMessage(data.message || 'Account created successfully.');
      } else {
        setAuthTab('user-login');
        setMessage(data.message || 'Account created. Waiting for admin approval.');
      }
    } catch (err) {
      setError(err.message);
    }
  }

  async function onRequestAadhaarOtp() {
    clearAlerts();
    const aadhaar = String(signupForm.aadhaar || '').replace(/\D/g, '');

    if (!/^\d{12}$/.test(aadhaar)) {
      setError('Please enter a valid 12-digit Aadhaar number.');
      return;
    }

    setAadhaarOtpSending(true);
    try {
      const response = await apiFetch('/auth/aadhaar-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ aadhaar })
      });
      const data = await response.json();
      setAadhaarChallengeId(data.challengeId || '');
      setAadhaarVerificationToken('');
      setAadhaarMasked(data.aadhaarMasked || '');
      setOtpDigits(['', '', '', '', '', '']);
      setSignupStep('otp');
      if (data.debugOtp) {
        setMessage(`OTP sent. Debug OTP: ${data.debugOtp}`);
      } else {
        setMessage('OTP sent to Aadhaar-linked mobile number.');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setAadhaarOtpSending(false);
    }
  }

  async function onVerifyAadhaarOtp() {
    clearAlerts();
    if (!aadhaarChallengeId) {
      setError('Please request Aadhaar OTP first.');
      return;
    }
    const otp = otpDigits.join('');
    if (!/^\d{6}$/.test(otp)) {
      setError('Please enter a valid OTP.');
      return;
    }

    setAadhaarOtpVerifying(true);
    try {
      const response = await apiFetch('/auth/aadhaar-otp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          challengeId: aadhaarChallengeId,
          otp
        })
      });
      const data = await response.json();
      setAadhaarVerificationToken(data.verificationToken || '');
      setAadhaarMasked(data.aadhaarMasked || aadhaarMasked);
      setMessage('Aadhaar verified successfully.');
    } catch (err) {
      setError(err.message);
    } finally {
      setAadhaarOtpVerifying(false);
    }
  }

  async function onStartFaceHandoff() {
    clearAlerts();
    if (!isBasicDetailsValid()) {
      setError('Provide all basic details (password 8+ chars) before face authentication.');
      return;
    }

    setFaceHandoffBusy(true);
    faceAutoCompletedSessionRef.current = '';
    try {
      const response = await apiFetch('/auth/face/handoff/init', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          name: signupForm.name,
          email: signupForm.email,
          phone: signupForm.phone,
          city: signupForm.city,
          password: signupForm.password
        })
      });
      const data = await response.json();
      setFaceHandoff({
        sessionId: data.sessionId,
        webToken: data.webToken,
        deepLink: data.deepLink,
        handoffUrl: data.handoffUrl || '',
        qrPayload: data.qrPayload,
        expiresAt: data.expiresAt,
        status: data.status || 'pending',
        error: null
      });

      try {
        const qrValue = data.handoffUrl || data.deepLink;
        const url = await QRCode.toDataURL(qrValue, {
          width: 220,
          margin: 1,
          color: {
            dark: '#0f172a',
            light: '#ffffff'
          }
        });
        setFaceQrDataUrl(url);
      } catch (err) {
        console.error('QR Gen Error:', err);
        setFaceQrError('Failed to generate QR Code locally.');
      }
      setMessage('Face authentication session started. Open ABHA app via QR/deep link.');
    } catch (err) {
      setError(err.message);
    } finally {
      setFaceHandoffBusy(false);
    }
  }

  async function pollFaceHandoffStatus(sessionId, webToken) {
    if (!sessionId || !webToken) return;
    try {
      const response = await apiFetch(`/auth/face/handoff/${encodeURIComponent(sessionId)}/status?webToken=${encodeURIComponent(webToken)}`);
      const data = await response.json();
      setFaceHandoff((prev) => {
        if (!prev || prev.sessionId !== sessionId) return prev;
        return {
          ...prev,
          status: data.status || prev.status,
          error: data.error || null,
          updatedAt: data.updatedAt || prev.updatedAt
        };
      });
    } catch (err) {
      setFaceHandoff((prev) => {
        if (!prev || prev.sessionId !== sessionId) return prev;
        return { ...prev, error: err.message || 'Unable to fetch face auth status' };
      });
    }
  }

  async function onCompleteFaceHandoff() {
    if (!faceHandoff?.sessionId || !faceHandoff?.webToken) {
      setError('Face auth session is not available.');
      return;
    }
    setFaceCompleteBusy(true);
    clearAlerts();
    try {
      const response = await apiFetch(`/auth/face/handoff/${encodeURIComponent(faceHandoff.sessionId)}/complete`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ webToken: faceHandoff.webToken })
      });
      const data = await response.json();
      setPendingSignup(data.user || null);
      resetSignupFlow();
      setSignupForm(signupDefaults);

      if (data.authenticated) {
        setMe(data.user || null);
        navigate('/dashboard');
        setMessage(data.message || 'Face auth successful. Dashboard access granted.');
      } else {
        setAuthTab('user-login');
        setMessage(data.message || 'Account created. Waiting for admin approval.');
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setFaceCompleteBusy(false);
    }
  }

  function isBasicDetailsValid() {
    return Boolean(
      String(signupForm.name || '').trim()
      && String(signupForm.email || '').trim()
      && String(signupForm.phone || '').trim()
      && String(signupForm.password || '').length >= 8
    );
  }

  async function validateSignupEmailAvailability() {
    const email = String(signupForm.email || '').trim().toLowerCase();
    if (!email) return false;

    setEmailCheckBusy(true);
    try {
      const response = await apiFetch('/auth/user/check-email', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email })
      });
      const data = await response.json();
      if (!data?.available) {
        setError('This email is already in use. Please use another email.');
        return false;
      }
      return true;
    } catch (err) {
      setError(err.message);
      return false;
    } finally {
      setEmailCheckBusy(false);
    }
  }

  function formatFaceTime(ms) {
    if (!ms || ms <= 0) return '00:00';
    const totalSec = Math.floor(ms / 1000);
    const min = Math.floor(totalSec / 60);
    const sec = totalSec % 60;
    return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
  }

  function onOtpDigitChange(index, value) {
    const nextValue = String(value || '').replace(/\D/g, '').slice(-1);
    setOtpDigits((prev) => {
      const copy = [...prev];
      copy[index] = nextValue;
      return copy;
    });
    if (nextValue && index < otpInputRefs.current.length - 1) {
      otpInputRefs.current[index + 1]?.focus();
    }
  }

  function onOtpDigitKeyDown(index, event) {
    if (event.key === 'Backspace') {
      if (otpDigits[index]) {
        setOtpDigits((prev) => {
          const copy = [...prev];
          copy[index] = '';
          return copy;
        });
        return;
      }
      if (index > 0) {
        otpInputRefs.current[index - 1]?.focus();
        setOtpDigits((prev) => {
          const copy = [...prev];
          copy[index - 1] = '';
          return copy;
        });
      }
    }
  }

  async function onLogout() {
    clearAlerts();

    try {
      await apiFetch('/auth/logout', { method: 'POST' });
      setMe(null);
      setAdminStats(null);
      setAdminUsers([]);
      setShowAllUsers(false);
      setSettingsForm(settingsDefaults);
      setApiCatalog([]);
      setSelectedApiKeys([]);
      setMyRequests([]);
      setAdminRequests([]);
      setAdminAccessProfiles([]);
      setSelectedAccessUser(null);
      setExpandUserDetails(false);
      setAuthTab('user-login');
      setMessage('Logged out.');
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadAdminPanel() {
    try {
      const [statsRes, usersRes] = await Promise.all([
        apiFetch('/api/admin/dashboard'),
        apiFetch('/api/admin/users')
      ]);
      const statsData = await statsRes.json();
      const usersData = await usersRes.json();

      setAdminStats(statsData.stats || null);
      const sortedUsers = [...(usersData.users || [])].sort((a, b) => {
        const aTime = new Date(a.createdAt || 0).getTime();
        const bTime = new Date(b.createdAt || 0).getTime();
        return bTime - aTime;
      });
      setAdminUsers(sortedUsers);
    } catch (err) {
      setError(err.message);
    }
  }

  async function approveUser(userId) {
    clearAlerts();
    try {
      await apiFetch(`/api/admin/users/${userId}/approve`, { method: 'POST' });
      setMessage('User approved successfully.');
      await loadAdminPanel();
    } catch (err) {
      setError(err.message);
    }
  }

  async function removeUser(userId) {
    clearAlerts();
    try {
      await apiFetch(`/api/admin/users/${userId}/delete`, { method: 'POST' });
      setMessage('User deleted.');
      await loadAdminPanel();
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadSettings() {
    setSettingsLoading(true);
    try {
      const response = await apiFetch('/api/user/settings');
      const data = await response.json();
      const next = { ...settingsDefaults, ...(data.settings || {}) };
      setSettingsForm({ ...next, preferredTheme: theme });
    } catch (err) {
      setError(err.message);
    } finally {
      setSettingsLoading(false);
    }
  }

  async function syncThemeFromServer() {
    try {
      const response = await apiFetch('/api/user/settings');
      const data = await response.json();
      const preferred = data?.settings?.preferredTheme;
      if (preferred === 'light' || preferred === 'dark') {
        applyTheme(preferred);
      }
    } catch {
      // Keep local theme if server sync is unavailable.
    }
  }

  async function onSaveSettings(event) {
    event.preventDefault();
    clearAlerts();

    try {
      const response = await apiFetch('/api/user/settings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(settingsForm)
      });
      const data = await response.json();
      const next = { ...settingsDefaults, ...(data.settings || {}) };
      setSettingsForm(next);
      applyTheme(next.preferredTheme || theme);
      setMessage('Settings saved successfully.');
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadApiCatalog() {
    setApiDocsLoading(true);
    try {
      const response = await apiFetch('/api/docs/catalog');
      const data = await response.json();
      setApiCatalog(data.sections || []);
      setSelectedApiKeys([]);
    } catch (err) {
      setError(err.message);
    } finally {
      setApiDocsLoading(false);
    }
  }

  async function loadMyRequests() {
    try {
      const response = await apiFetch('/api/docs/requests/mine');
      const data = await response.json();
      setMyRequests(data.requests || []);
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadAdminRequests() {
    try {
      const response = await apiFetch('/api/admin/docs/requests?status=pending');
      const data = await response.json();
      setAdminRequests(data.requests || []);
    } catch (err) {
      setError(err.message);
    }
  }

  async function loadAdminAccessProfiles() {
    try {
      const response = await apiFetch('/api/admin/docs/users-access');
      const data = await response.json();
      setAdminAccessProfiles(data.profiles || []);
    } catch (err) {
      setError(err.message);
    }
  }

  async function viewAccessUserDetails(userSub) {
    setSelectedAccessUserLoading(true);
    setExpandUserDetails(false);
    try {
      const response = await apiFetch(`/api/admin/docs/users-access/${encodeURIComponent(userSub)}`);
      const data = await response.json();
      setSelectedAccessUser(data.profile || null);
    } catch (err) {
      setError(err.message);
    } finally {
      setSelectedAccessUserLoading(false);
    }
  }

  async function revokeApiAccess(userSub, apiKey) {
    clearAlerts();
    const key = `${userSub}:${apiKey}`;
    setRevokeBusyKey(key);
    try {
      await apiFetch(`/api/admin/docs/users-access/${encodeURIComponent(userSub)}/revoke`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ apiKey })
      });
      setMessage(`API access removed: ${apiKey}`);
      await Promise.all([loadAdminAccessProfiles(), viewAccessUserDetails(userSub), loadApiCatalog()]);
    } catch (err) {
      setError(err.message);
    } finally {
      setRevokeBusyKey('');
    }
  }

  function toggleApiSelection(apiKey) {
    setSelectedApiKeys((prev) => (
      prev.includes(apiKey)
        ? prev.filter((key) => key !== apiKey)
        : [...prev, apiKey]
    ));
  }

  async function onSubmitAccessRequest(event) {
    event.preventDefault();
    clearAlerts();

    try {
      const response = await apiFetch('/api/docs/requests', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ apiKeys: selectedApiKeys, note: requestNote })
      });
      const data = await response.json();
      setMessage(`Request submitted (${data.request?.apiKeys?.length || 0} APIs).`);
      setSelectedApiKeys([]);
      setRequestNote('');
      await Promise.all([loadMyRequests(), loadApiCatalog()]);
    } catch (err) {
      setError(err.message);
    }
  }

  async function onResolveRequest(requestId, action) {
    clearAlerts();
    setRequestActionId(requestId);

    try {
      await apiFetch(`/api/admin/docs/requests/${requestId}/${action}`, { method: 'POST' });
      setMessage(action === 'approve' ? 'Request approved.' : 'Request rejected.');
      await Promise.all([loadAdminRequests(), loadAdminAccessProfiles(), loadApiCatalog()]);
    } catch (err) {
      setError(err.message);
    } finally {
      setRequestActionId('');
    }
  }

  function DashboardLayout({ children, activeTab = 'overview' }) {
    const navItems = [
      { id: 'overview', label: 'Overview', icon: 'OV', path: '/dashboard' },
      { id: 'settings', label: 'Settings', icon: 'ST', path: '/settings' },
      isAdmin
        ? { id: 'functionality', label: 'Add Functionality', icon: 'NF', path: '/admin/functionality' }
        : { id: 'requests', label: 'Request Access', icon: 'RQ', path: '/request-access' }
    ];

    return (
      <div className="dashboard-layout">
        <aside className={`sidebar ${sidebarCollapsed ? 'collapsed' : ''}`}>
          <div className="sidebar-logo">
            <div className="sidebar-logo-mark">C</div>
            <div className="sidebar-logo-copy">
              <h1>CDIS Suite</h1>
              <p>Classic Console</p>
            </div>
            <button
              className="sidebar-toggle"
              type="button"
              onClick={() => setSidebarCollapsed((prev) => !prev)}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {sidebarCollapsed ? '>>' : '<<'}
            </button>
          </div>

          <nav className="sidebar-nav">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                onClick={() => navigate(item.path)}
              >
                <span className="nav-icon">{item.icon}</span>
                <span className="nav-text">{item.label}</span>
              </button>
            ))}
          </nav>

          <div className="sidebar-footer">
            <div className="support-badge">
              <span className="nav-icon">PR</span>
              <div className="nav-text">
                <strong>{isAdmin ? 'Admin Mode' : 'User Mode'}</strong>
              </div>
            </div>
          </div>
        </aside>

        <div className="main-wrapper">
          <header className="topbar">
            <button className="btn" onClick={toggleTheme}>
              {theme === 'light' ? '🌙' : '☀️'}
            </button>
            <button className="btn danger" onClick={onLogout}>Sign Out</button>
          </header>
          <main className="content-area">{children}</main>
        </div>
      </div>
    );
  }

  function EndpointCard({ endpoint, isRequestMode = false }) {
    const checked = selectedApiKeys.includes(endpoint.key);
    return (
      <article className="api-endpoint-card">
        <div className="api-endpoint-head">
          <div>
            <span className={`http-badge method-${endpoint.method.toLowerCase()}`}>{endpoint.method}</span>
            <code className="api-path">{endpoint.path}</code>
          </div>
          {isRequestMode && !endpoint.granted && (
            <label className="api-select">
              <input
                type="checkbox"
                checked={checked}
                onChange={() => toggleApiSelection(endpoint.key)}
              />
              Request
            </label>
          )}
          {endpoint.granted && <span className="api-granted">Access Granted</span>}
        </div>

        <h4>{endpoint.title}</h4>
        <p className="api-endpoint-desc">{endpoint.description}</p>
        <p className="api-endpoint-auth">
          <strong>Auth:</strong>{' '}
          <span className={`auth-badge ${endpoint.authType === 'public' ? 'public' : 'bearer'}`}>
            {endpoint.auth}
          </span>
        </p>

        <pre className={`api-response ${endpoint.responseVisible ? '' : 'blurred'}`}>
          {JSON.stringify(endpoint.sampleResponse, null, 2)}
        </pre>
        {!endpoint.responseVisible && <p className="api-note">Response preview locked. Request access to unlock.</p>}
      </article>
    );
  }

  function adminDashboard() {
    const totalUsers = adminStats?.totalUsers ?? 0;
    const pendingUsers = adminStats?.pendingApprovals ?? 0;
    const approvedUsers = Math.max(0, totalUsers - pendingUsers);
    const pendingList = adminUsers.filter((user) => user.status === 'pending');
    const pendingApiRequestsCount = adminStats?.pendingApiAccessRequests ?? adminRequests.filter((item) => item.status === 'pending').length;
    const topPendingApiRequests = adminRequests.filter((item) => item.status === 'pending').slice(0, 5);
    const recentUsersLimit = 5;
    const usersForTable = showAllUsers ? adminUsers : adminUsers.slice(0, recentUsersLimit);
    const canToggleUsers = adminUsers.length > recentUsersLimit;

    function pendingApprovalList() {
      if (topPendingApiRequests.length === 0) {
        return <p className="empty-note">No pending API access requests.</p>;
      }

      return (
        <div className="request-list">
          {topPendingApiRequests.map((request) => (
            <div key={request.id} className="request-item">
              <div>
                <strong>{request.userName || 'User'}</strong>
                <p>{request.userEmail || request.userSub}</p>
                <small>Requested: {request.apiKeys.join(', ')}</small>
              </div>
              <div className="request-actions">
                <button className="btn" onClick={() => viewAccessUserDetails(request.userSub)}>View User</button>
                <button
                  className="btn admin-btn"
                  onClick={() => onResolveRequest(request.id, 'approve')}
                  disabled={requestActionId === request.id}
                >
                  Approve
                </button>
              </div>
            </div>
          ))}
        </div>
      );
    }

    function selectedUserProfile() {
      if (!selectedAccessUser) return null;

      const user = selectedAccessUser.user || {};
      const name = selectedAccessUser.userName || user.name || 'Unknown User';
      const email = selectedAccessUser.userEmail || user.email || selectedAccessUser.userSub;
      const createdAt = user.createdAt ? new Date(user.createdAt).toLocaleString() : '-';
      const approvedAt = user.approvedAt ? new Date(user.approvedAt).toLocaleString() : '-';
      const aadhaarMasked = user.aadhaar?.masked || (user.aadhaar?.last4 ? `XXXXXXXX${user.aadhaar.last4}` : '-');
      const aadhaarVerifiedAt = user.aadhaar?.verifiedAt ? new Date(user.aadhaar.verifiedAt).toLocaleString() : '-';
      const aadhaarProvider = user.aadhaar?.provider || '-';
      const aadhaarVerified = Boolean(user.aadhaar?.verifiedAt);

      return (
        <div className="user-meta-grid">
          <div><span>Name</span><strong>{name}</strong></div>
          <div><span>Email</span><strong>{email}</strong></div>
          <div><span>User ID</span><strong>{selectedAccessUser.userSub}</strong></div>
          <div><span>Role</span><strong>{user.role || '-'}</strong></div>
          <div><span>Status</span><strong>{user.status || '-'}</strong></div>
          <div><span>Phone</span><strong>{user.phone || '-'}</strong></div>
          <div><span>City</span><strong>{user.city || '-'}</strong></div>
          <div><span>Created</span><strong>{createdAt}</strong></div>
          <div><span>Approved At</span><strong>{approvedAt}</strong></div>
          <div><span>Aadhaar</span><strong>{aadhaarMasked}</strong></div>
          <div><span>Aadhaar Provider</span><strong>{aadhaarProvider}</strong></div>
          <div><span>Aadhaar Verified</span><strong>{aadhaarVerified ? 'Yes' : 'No'}</strong></div>
          <div><span>Aadhaar Verified At</span><strong>{aadhaarVerifiedAt}</strong></div>
          <div><span>Total Requests</span><strong>{selectedAccessUser.totalRequests ?? 0}</strong></div>
        </div>
      );
    }

    function expandedUserDetailsModal() {
      if (!expandUserDetails || !selectedAccessUser) return null;

      return (
        <div className="modal-overlay" onClick={() => setExpandUserDetails(false)}>
          <div className="modal-card" onClick={(event) => event.stopPropagation()}>
            <div className="modal-head">
              <h4>Expanded User Details</h4>
              <button className="btn" onClick={() => setExpandUserDetails(false)}>Close</button>
            </div>

            {selectedAccessUser.grantedApis?.length ? (
              <div className="granted-chip-wrap">
                {selectedAccessUser.grantedApis.map((api) => (
                  <div key={api.key} className="granted-chip">
                    <span>{api.method} {api.path}</span>
                    <button
                      className="btn danger"
                      onClick={() => revokeApiAccess(selectedAccessUser.userSub, api.key)}
                      disabled={revokeBusyKey === `${selectedAccessUser.userSub}:${api.key}`}
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="empty-note">No granted APIs yet.</p>
            )}

            <div style={{ marginTop: '14px' }}>
              <strong style={{ fontSize: '0.82rem' }}>Request History</strong>
              {selectedAccessUser.requests?.length ? (
                <div className="request-list" style={{ marginTop: '8px' }}>
                  {selectedAccessUser.requests.map((request) => (
                    <div key={request.id} className="request-item">
                      <div>
                        <small>{new Date(request.createdAt).toLocaleString()}</small>
                        <p>APIs: {request.apiKeys.join(', ')}</p>
                      </div>
                      <span className={`status-pill ${request.status === 'approved' ? 'approved' : request.status === 'pending' ? 'pending' : 'rejected'}`}>
                        {request.status}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="empty-note">No request history.</p>
              )}
            </div>
          </div>
        </div>
      );
    }

    return (
      <DashboardLayout activeTab="overview">
        <div className="page-header">
          <h2>Overview</h2>
        </div>

        <section className="admin-kpis">
          <article className="kpi-card">
            <span>Members</span>
            <strong>{totalUsers}</strong>
          </article>
          <article className="kpi-card warning">
            <span>Pending</span>
            <strong>{pendingUsers}</strong>
          </article>
          <article className="kpi-card success">
            <span>Active</span>
            <strong>{approvedUsers}</strong>
          </article>
          <article className="kpi-card">
            <span>API Requests</span>
            <strong>{pendingApiRequestsCount}</strong>
          </article>
        </section>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '24px' }}>
          <section className="admin-panel">
            <h3>Pending Queue</h3>
            {pendingList.length === 0 ? (
              <p className="empty-note">No pending requests.</p>
            ) : (
              <div className="pending-list">
                {pendingList.map((user) => (
                  <div key={user.id} className="pending-item">
                    <div>
                      <strong>{user.name}</strong>
                      <p style={{ margin: '2px 0 0', color: 'var(--text-muted)' }}>{user.email}</p>
                    </div>
                    <button className="btn admin-btn" onClick={() => approveUser(user.id)}>Approve</button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="admin-panel">
            <h3>User Registry</h3>
            <div className="table-wrap">
              <table className="admin-table">
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {usersForTable.length === 0 ? (
                    <tr><td colSpan="3" className="empty-note">Empty registry.</td></tr>
                  ) : usersForTable.map((user) => (
                    <tr key={user.id}>
                      <td>
                        <strong>{user.name}</strong>
                        <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{user.email}</div>
                        <div style={{ marginTop: '6px' }}>
                          <span className={`aadhaar-pill ${user.aadhaar?.verifiedAt ? 'verified' : 'unverified'}`}>
                            {user.aadhaar?.verifiedAt ? 'Aadhaar Verified' : 'Aadhaar Not Verified'}
                          </span>
                        </div>
                      </td>
                      <td>
                        <span className={`status-pill ${user.status === 'approved' ? 'approved' : 'pending'}`}>
                          {user.status}
                        </span>
                      </td>
                      <td>
                        <div className="row-actions">
                          {user.status !== 'approved' && (
                            <button className="btn" onClick={() => approveUser(user.id)}>Approve</button>
                          )}
                          <button className="btn danger" onClick={() => removeUser(user.id)}>Delete</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {canToggleUsers && (
              <div style={{ marginTop: '12px' }}>
                <button className="btn" onClick={() => setShowAllUsers((prev) => !prev)}>
                  {showAllUsers ? `Show Recent (${recentUsersLimit})` : `Show All (${adminUsers.length})`}
                </button>
              </div>
            )}
          </section>

        </div>

        <section className="admin-panel">
          <h3>User Access Details</h3>
          <div style={{ marginBottom: '12px' }}>
            <strong style={{ fontSize: '0.83rem' }}>Pending Approval List</strong>
            <div style={{ marginTop: '8px' }}>{pendingApprovalList()}</div>
          </div>
          {selectedAccessUserLoading ? (
            <p className="empty-note">Loading user details...</p>
          ) : !selectedAccessUser ? (
            <p className="empty-note">Select a user from API requests to inspect details.</p>
          ) : (
            <div className="user-access-detail">
              {selectedUserProfile()}
              <div style={{ marginTop: '12px' }}>
                <button className="btn" onClick={() => setExpandUserDetails((prev) => !prev)}>
                  Expand Details
                </button>
              </div>
              {expandedUserDetailsModal()}
            </div>
          )}
        </section>
      </DashboardLayout>
    );
  }

  function userDashboardView() {
    return (
      <DashboardLayout activeTab="overview">
        <div className="page-header">
          <h2>Dashboard</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.875rem', marginTop: '4px' }}>Welcome back. Here is a summary of your workspace account.</p>
        </div>

        <div className="dashboard-grid-pro">
          <section className="profile-card-pro">
            <div className="profile-header-pro">
              <div className="profile-avatar-big">{me?.name?.charAt(0) || 'U'}</div>
              <div className="profile-meta-pro">
                <h3>{me?.name}</h3>
                <span className="status-badge approved">Active Account</span>
              </div>
            </div>

            <div className="profile-details-pro">
              <div className="detail-item-pro">
                <span className="label">Email Address</span>
                <span className="value">{me?.email}</span>
              </div>
              <div className="detail-item-pro">
                <span className="label">Workspace Role</span>
                <span className="value" style={{ textTransform: 'capitalize' }}>{me?.role} Edition</span>
              </div>
              <div className="detail-item-pro">
                <span className="label">Member Since</span>
                <span className="value">Recent</span>
              </div>
            </div>
          </section>

          <section className="info-panel-pro">
            <h4>Quick Actions</h4>
            <div className="action-grid-pro">
              <button className="action-card-pro" onClick={() => navigate('/settings')}>
                <span className="icon">⚙️</span>
                <strong>Manage Theme</strong>
                <p>Customize your dark/light workspace.</p>
              </button>
              <button className="action-card-pro" onClick={() => navigate('/request-access')}>
                <span className="icon">🔑</span>
                <strong>API Request</strong>
                <p>Unlock more functionality.</p>
              </button>
            </div>
          </section>
        </div>
      </DashboardLayout>
    );
  }

  function settingsPageView() {
    return (
      <DashboardLayout activeTab="settings">
        <div className="page-header">
          <h2>Settings</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.875rem', marginTop: '4px' }}>
            Configure your individual workspace and security preferences.
          </p>
        </div>

        <section className="settings-container">
          {settingsLoading ? (
            <div className="loading-state">
              <span className="spinner"></span>
              <p>Fetching your preferences...</p>
            </div>
          ) : (
            <form className="settings-form-pro" onSubmit={onSaveSettings}>
              <div className="settings-section">
                <div className="section-info">
                  <h4>Visual Appearance</h4>
                  <p>Customize the interface mode and theme for your workspace.</p>
                </div>
                <div className="section-content">
                  <div className="form-group">
                    <label>Interface Mode</label>
                    <div className="theme-options">
                      <button
                        type="button"
                        className={`theme-btn ${settingsForm.preferredTheme === 'light' ? 'active' : ''}`}
                        onClick={() => {
                          setSettingsForm(p => ({ ...p, preferredTheme: 'light' }));
                          applyTheme('light');
                        }}
                      >
                        <span className="icon">☀️</span>
                        <span>Normal (Light)</span>
                      </button>
                      <button
                        type="button"
                        className={`theme-btn ${settingsForm.preferredTheme === 'dark' ? 'active' : ''}`}
                        onClick={() => {
                          setSettingsForm(p => ({ ...p, preferredTheme: 'dark' }));
                          applyTheme('dark');
                        }}
                      >
                        <span className="icon">🌙</span>
                        <span>Midnight (Dark)</span>
                      </button>
                    </div>
                  </div>

                  <div className="form-group">
                    <label>Dashboard Layout Density</label>
                    <select
                      className="select-pro"
                      value={settingsForm.dashboardDensity}
                      onChange={(e) => setSettingsForm(prev => ({ ...prev, dashboardDensity: e.target.value }))}
                    >
                      <option value="comfortable">Comfortable Environment</option>
                      <option value="compact">Focus / Compact Mode</option>
                    </select>
                  </div>
                </div>
              </div>

              <div className="settings-separator"></div>

              <div className="settings-section">
                <div className="section-info">
                  <h4>Regional & Time</h4>
                  <p>Set your primary timezone for dashboard logs and alerts.</p>
                </div>
                <div className="section-content">
                  <div className="form-group">
                    <label>Primary Timezone</label>
                    <input
                      className="input-pro"
                      type="text"
                      value={settingsForm.timezone}
                      placeholder="Asia/Kolkata"
                      onChange={(e) => setSettingsForm(prev => ({ ...prev, timezone: e.target.value }))}
                    />
                    <span className="input-hint">Default workspace timezone for all members.</span>
                  </div>
                </div>
              </div>

              <div className="settings-separator"></div>

              <div className="settings-section">
                <div className="section-info">
                  <h4>Workspace Communications</h4>
                  <p>Toggle alert protocols for security and account events.</p>
                </div>
                <div className="section-content">
                  <div className="toggle-group">
                    <div className="toggle-info">
                      <strong>Email Protocol</strong>
                      <p>Send critical system alerts and weekly identity summaries.</p>
                    </div>
                    <label className="switch">
                      <input
                        type="checkbox"
                        checked={settingsForm.emailNotifications}
                        onChange={(e) => setSettingsForm(prev => ({ ...prev, emailNotifications: e.target.checked }))}
                      />
                      <span className="slider"></span>
                    </label>
                  </div>

                  <div className="toggle-group">
                    <div className="toggle-info">
                      <strong>SMS Alerts</strong>
                      <p>Instant mobile verification and 2FA event notifications.</p>
                    </div>
                    <label className="switch">
                      <input
                        type="checkbox"
                        checked={settingsForm.smsAlerts}
                        onChange={(e) => setSettingsForm(prev => ({ ...prev, smsAlerts: e.target.checked }))}
                      />
                      <span className="slider"></span>
                    </label>
                  </div>
                </div>
              </div>

              <div className="settings-footer">
                <button className="btn admin-btn save-btn" type="submit">Commit Preferences</button>
              </div>
            </form>
          )}
        </section>
      </DashboardLayout>
    );
  }

  function adminFunctionalityView() {
    const allEndpoints = apiCatalog.flatMap((section) => section.endpoints || []);
    const publicCount = allEndpoints.filter((item) => item.authType === 'public').length;
    const bearerCount = allEndpoints.filter((item) => item.authType === 'bearer').length;

    function selectedUserProfile() {
      if (!selectedAccessUser) return null;

      const user = selectedAccessUser.user || {};
      const name = selectedAccessUser.userName || user.name || 'Unknown User';
      const email = selectedAccessUser.userEmail || user.email || selectedAccessUser.userSub;
      const createdAt = user.createdAt ? new Date(user.createdAt).toLocaleString() : '-';
      const approvedAt = user.approvedAt ? new Date(user.approvedAt).toLocaleString() : '-';
      const aadhaarMasked = user.aadhaar?.masked || (user.aadhaar?.last4 ? `XXXXXXXX${user.aadhaar.last4}` : '-');
      const aadhaarVerifiedAt = user.aadhaar?.verifiedAt ? new Date(user.aadhaar.verifiedAt).toLocaleString() : '-';
      const aadhaarProvider = user.aadhaar?.provider || '-';
      const aadhaarVerified = Boolean(user.aadhaar?.verifiedAt);

      return (
        <div className="user-meta-grid">
          <div><span>Name</span><strong>{name}</strong></div>
          <div><span>Email</span><strong>{email}</strong></div>
          <div><span>User ID</span><strong>{selectedAccessUser.userSub}</strong></div>
          <div><span>Role</span><strong>{user.role || '-'}</strong></div>
          <div><span>Status</span><strong>{user.status || '-'}</strong></div>
          <div><span>Phone</span><strong>{user.phone || '-'}</strong></div>
          <div><span>City</span><strong>{user.city || '-'}</strong></div>
          <div><span>Created</span><strong>{createdAt}</strong></div>
          <div><span>Approved At</span><strong>{approvedAt}</strong></div>
          <div><span>Aadhaar</span><strong>{aadhaarMasked}</strong></div>
          <div><span>Aadhaar Provider</span><strong>{aadhaarProvider}</strong></div>
          <div><span>Aadhaar Verified</span><strong>{aadhaarVerified ? 'Yes' : 'No'}</strong></div>
          <div><span>Aadhaar Verified At</span><strong>{aadhaarVerifiedAt}</strong></div>
          <div><span>Total Requests</span><strong>{selectedAccessUser.totalRequests ?? 0}</strong></div>
        </div>
      );
    }

    function expandedUserDetailsModal() {
      if (!expandUserDetails || !selectedAccessUser) return null;

      return (
        <div className="modal-overlay" onClick={() => setExpandUserDetails(false)}>
          <div className="modal-card" onClick={(event) => event.stopPropagation()}>
            <div className="modal-head">
              <h4>Expanded User Details</h4>
              <button className="btn" onClick={() => setExpandUserDetails(false)}>Close</button>
            </div>

            {selectedAccessUser.grantedApis?.length ? (
              <div className="granted-chip-wrap">
                {selectedAccessUser.grantedApis.map((api) => (
                  <div key={api.key} className="granted-chip">
                    <span>{api.method} {api.path}</span>
                    <button
                      className="btn danger"
                      onClick={() => revokeApiAccess(selectedAccessUser.userSub, api.key)}
                      disabled={revokeBusyKey === `${selectedAccessUser.userSub}:${api.key}`}
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <p className="empty-note">No granted APIs yet.</p>
            )}

            <div style={{ marginTop: '14px' }}>
              <strong style={{ fontSize: '0.82rem' }}>Request History</strong>
              {selectedAccessUser.requests?.length ? (
                <div className="request-list" style={{ marginTop: '8px' }}>
                  {selectedAccessUser.requests.map((request) => (
                    <div key={request.id} className="request-item">
                      <div>
                        <small>{new Date(request.createdAt).toLocaleString()}</small>
                        <p>APIs: {request.apiKeys.join(', ')}</p>
                      </div>
                      <span className={`status-pill ${request.status === 'approved' ? 'approved' : request.status === 'pending' ? 'pending' : 'rejected'}`}>
                        {request.status}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="empty-note">No request history.</p>
              )}
            </div>
          </div>
        </div>
      );
    }

    return (
      <DashboardLayout activeTab="functionality">
        <div className="page-header">
          <h2>Add New Functionality</h2>
          <p className="page-subtext">Admin can review API access requests and control visibility in docs.</p>
        </div>

        <section className="admin-panel">
          <h3>Security Matrix</h3>
          <div className="request-item">
            <div>
              <strong>Public APIs: {publicCount}</strong>
              <p>Read-only/discovery endpoints only.</p>
            </div>
            <div>
              <strong>Bearer Protected APIs: {bearerCount}</strong>
              <p>Sensitive operations require JWT bearer token.</p>
            </div>
          </div>
        </section>

        <section className="admin-panel">
          <h3>User API Access Control</h3>
          {adminAccessProfiles.length === 0 ? (
            <p className="empty-note">No user access profiles available.</p>
          ) : (
            <div className="request-list">
              {adminAccessProfiles.map((profile) => (
                <div key={profile.userSub} className="request-item">
                  <div>
                    <strong>{profile.userName || profile.user?.name || 'Unknown User'}</strong>
                    <p>{profile.userEmail || profile.user?.email || profile.userSub}</p>
                    <small>Granted: {profile.totalGranted} APIs</small>
                  </div>
                  <div className="request-actions">
                    <button className="btn" onClick={() => viewAccessUserDetails(profile.userSub)}>Details</button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="admin-panel">
          <h3>Selected User Details</h3>
          {selectedAccessUserLoading ? (
            <p className="empty-note">Loading user details...</p>
          ) : !selectedAccessUser ? (
            <p className="empty-note">Select any user above to view details and remove APIs.</p>
          ) : (
            <div className="user-access-detail">
              {selectedUserProfile()}
              <div style={{ marginTop: '12px' }}>
                <button className="btn" onClick={() => setExpandUserDetails((prev) => !prev)}>
                  Expand Details
                </button>
              </div>
              {expandedUserDetailsModal()}
            </div>
          )}
        </section>

        <section className="admin-panel">
          <h3>API Reference Documentation (Admin View)</h3>
          {apiDocsLoading ? (
            <p className="empty-note">Loading API docs...</p>
          ) : (
            <div className="api-section-list">
              {apiCatalog.map((section) => (
                <div key={section.sectionKey} className="api-section">
                  <h4>{section.title}</h4>
                  <div className="api-card-grid">
                    {section.endpoints.map((endpoint) => (
                      <EndpointCard key={endpoint.key} endpoint={endpoint} />
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </DashboardLayout>
    );
  }

  function userRequestAccessView() {
    return (
      <DashboardLayout activeTab="requests">
        <div className="page-header">
          <h2>Request API Access</h2>
          <p className="page-subtext">
            You can see only 1-2-3 APIs per documentation section. Response stays blurred until admin approval.
          </p>
          <p className="page-subtext">
            Auth labels are strict now: only selected public endpoints are no-auth, sensitive ones are bearer-protected.
          </p>
        </div>

        <section className="admin-panel">
          <h3>Choose APIs and Request Access</h3>
          <form onSubmit={onSubmitAccessRequest} className="request-form">
            <div className="settings-row">
              <span>Reason / Note (optional)</span>
              <input
                type="text"
                value={requestNote}
                maxLength={300}
                placeholder="Need access for integration and testing"
                onChange={(e) => setRequestNote(e.target.value)}
              />
            </div>

            {apiDocsLoading ? (
              <p className="empty-note">Loading API docs...</p>
            ) : (
              <div className="api-section-list">
                {apiCatalog.map((section) => (
                  <div key={section.sectionKey} className="api-section">
                    <h4>{section.title}</h4>
                    <div className="api-card-grid">
                      {section.endpoints.map((endpoint) => (
                        <EndpointCard key={endpoint.key} endpoint={endpoint} isRequestMode />
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="settings-actions">
              <button className="btn admin-btn" type="submit" disabled={selectedApiKeys.length === 0}>
                Submit Request ({selectedApiKeys.length})
              </button>
            </div>
          </form>
        </section>

        <section className="admin-panel">
          <h3>My Requests</h3>
          {myRequests.length === 0 ? (
            <p className="empty-note">No requests submitted yet.</p>
          ) : (
            <div className="request-list">
              {myRequests.map((request) => (
                <div key={request.id} className="request-item">
                  <div>
                    <strong>Request #{request.id.slice(0, 8)}</strong>
                    <p>APIs: {request.apiKeys.join(', ')}</p>
                    <small>{new Date(request.createdAt).toLocaleString()}</small>
                  </div>
                  <span className={`status-pill ${request.status === 'approved' ? 'approved' : request.status === 'pending' ? 'pending' : ''}`}>
                    {request.status}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </DashboardLayout>
    );
  }

  function renderAuthenticatedView() {
    if (appPath === '/settings') {
      return settingsPageView();
    }

    if (isAdmin && appPath === '/admin/functionality') {
      return adminFunctionalityView();
    }

    if (!isAdmin && appPath === '/request-access') {
      return userRequestAccessView();
    }

    return isAdmin ? adminDashboard() : userDashboardView();
  }

  function authView() {
    return (
      <main className="auth-wrap">
        <div className="auth-card-pro">
          <div className="auth-theme-toggle">
            <button className="btn" type="button" onClick={toggleTheme}>
              {theme === 'light' ? '🌙' : '☀️'}
            </button>
          </div>
          <header className="brand-auth">
            <h1>CDIS Suite</h1>
            <p>Secure Identity Access</p>
          </header>

          <section className="auth-main">
            <header className="auth-card-header" style={{ marginBottom: '24px' }}>
              <h2 style={{ fontSize: '1rem', fontWeight: '600', margin: '0' }}>
                {tab === 'user-login' ? 'Sign in' : tab === 'signup' ? 'Create account' : 'Admin access'}
              </h2>
            </header>

            {tab === 'user-login' && (
              <form className="auth-form" onSubmit={onUserLogin}>
                <label>Email address</label>
                <input
                  type="text"
                  placeholder="name@company.com"
                  required
                  value={userForm.email}
                  onChange={(e) => setUserForm((prev) => ({ ...prev, email: e.target.value }))}
                />

                <label>Password</label>
                <input
                  type="password"
                  placeholder="••••••••"
                  required
                  value={userForm.password}
                  onChange={(e) => setUserForm((prev) => ({ ...prev, password: e.target.value }))}
                />

                <button className="primary" type="submit">Continue</button>

                {pendingSignup && (
                  <p className="text-warning" style={{ margin: '8px 0 0', fontSize: '0.8125rem' }}>
                    Pending approval: {pendingSignup.email}
                  </p>
                )}

                <footer className="auth-footer" style={{ marginTop: '16px', fontSize: '0.8125rem', textAlign: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>No account? </span>
                  <button type="button" className="auth-link" onClick={() => setAuthTab('signup')}>
                    Sign up
                  </button>
                  <span style={{ color: 'var(--text-muted)', margin: '0 8px' }}>•</span>
                  <button type="button" className="auth-link" onClick={() => setAuthTab('admin-login')}>
                    Admin
                  </button>
                </footer>
              </form>
            )}

            {tab === 'signup' && (
              <form className="auth-form" onSubmit={onSignup} autoComplete="off">
                <div className="signup-progress">
                  <div className="progress-line">
                    <div
                      className="progress-line-fill"
                      style={{
                        width: signupStep === 'details' ? '0%' : signupStep === 'aadhaar' ? '50%' : '100%'
                      }}
                    />
                  </div>
                  <div className={`progress-step ${signupStep === 'details' ? 'active' : 'completed'}`}>
                    1
                    <span>Account</span>
                  </div>
                  <div className={`progress-step ${signupStep === 'aadhaar' ? 'active' : signupStep === 'otp' ? 'completed' : ''}`}>
                    2
                    <span>Identity</span>
                  </div>
                  <div className={`progress-step ${signupStep === 'otp' ? 'active' : ''}`}>
                    3
                    <span>Secure</span>
                  </div>
                </div>

                <div className="signup-steps">
                  <div
                    className="signup-steps-track"
                    style={{
                      transform: 'none'
                    }}
                  >
                    {/* STEP 1: BASIC DETAILS */}
                    <section
                      className="signup-step-panel"
                      style={{ display: signupStep === 'details' ? 'flex' : 'none' }}
                    >
                      <header className="step-header">
                        <h3>Tell us about yourself</h3>
                        <p>Enter your basic information to get started.</p>
                      </header>

                      <div className="form-group">
                        <label>Full Name</label>
                        <input
                          type="text"
                          placeholder="e.g. Shivam Singh"
                          required
                          value={signupForm.name}
                          onChange={(e) => setSignupForm((prev) => ({ ...prev, name: e.target.value }))}
                        />
                      </div>

                      <div className="form-group">
                        <label>Email Address</label>
                        <input
                          type="email"
                          placeholder="name@company.com"
                          required
                          value={signupForm.email}
                          onChange={(e) => setSignupForm((prev) => ({ ...prev, email: e.target.value }))}
                        />
                      </div>

                      <div className="form-group">
                        <label>Mobile Number</label>
                        <input
                          type="tel"
                          placeholder="+91 00000 00000"
                          required
                          value={signupForm.phone}
                          onChange={(e) => setSignupForm((prev) => ({ ...prev, phone: e.target.value }))}
                        />
                      </div>

                      <div className="form-group">
                        <label>Create Password</label>
                        <input
                          type="password"
                          minLength={8}
                          placeholder="At least 8 characters"
                          required
                          value={signupForm.password}
                          onChange={(e) => setSignupForm((prev) => ({ ...prev, password: e.target.value }))}
                        />
                      </div>

                      <button
                        type="button"
                        className="primary"
                        onClick={async () => {
                          if (!isBasicDetailsValid()) {
                            setError('Provide all details (password 8+ chars) to proceed.');
                            return;
                          }
                          const isEmailAvailable = await validateSignupEmailAvailability();
                          if (!isEmailAvailable) {
                            return;
                          }
                          clearAlerts();
                          setSignupStep('aadhaar');
                        }}
                        disabled={emailCheckBusy}
                      >
                        <span className="btn-label">{emailCheckBusy ? 'Checking Email...' : 'Proceed to Verification'}</span>
                      </button>

                      <div className="face-auth-divider">
                        <span>or</span>
                      </div>

                      <button
                        type="button"
                        className="btn"
                        onClick={onStartFaceHandoff}
                        disabled={faceHandoffBusy}
                      >
                        <span className="btn-label">{faceHandoffBusy ? 'Starting Face Auth...' : 'Use ABHA Face App'}</span>
                      </button>

                      {faceHandoff && (
                        <div className="face-handoff-card">
                          <div className="face-handoff-head">
                            <strong>ABHA Face Handoff</strong>
                            <span className={`status-pill ${faceHandoff.status === 'completed' ? 'approved' : faceHandoff.status === 'failed' ? 'rejected' : 'pending'}`}>
                              {faceHandoff.status}
                            </span>
                          </div>
                          <p className="face-handoff-note">Scan QR or open deep link in your mobile app, then complete face authentication.</p>

                          <div className="face-handoff-qr-wrap">
                            {faceQrDataUrl ? (
                              <img
                                src={faceQrDataUrl}
                                alt="Face Auth QR"
                                width="180"
                                height="180"
                              />
                            ) : (
                              <p className="empty-note" style={{ margin: 0 }}>
                                {faceQrError || 'Generating QR...'}
                              </p>
                            )}
                            <code className="face-deeplink">{faceHandoff.handoffUrl || faceHandoff.deepLink}</code>
                          </div>

                          {faceHandoff.error && (
                            <p className="text-warning" style={{ margin: '8px 0 0' }}>{faceHandoff.error}</p>
                          )}

                          <div className="face-handoff-wait">
                            <div className="face-loading-spinner" />
                            <p className="face-wait-title">
                              {faceHandoff.status === 'completed' || faceCompleteBusy
                                ? 'Verification successful. Opening dashboard...'
                                : 'Waiting for face verification...'}
                            </p>
                            <p className="face-wait-subtitle">
                              Time left: {formatFaceTime(faceTimeLeftMs)}
                            </p>
                          </div>
                        </div>
                      )}
                    </section>

                    {/* STEP 2: AADHAAR ENTRY */}
                    <section
                      className="signup-step-panel"
                      style={{ display: signupStep === 'aadhaar' ? 'flex' : 'none' }}
                    >
                      <header className="step-header">
                        <h3>Identity Verification</h3>
                        <p>We use Aadhaar to ensure the security of your workspace.</p>
                      </header>

                      <div className="form-group" style={{ marginTop: '20px' }}>
                        <label>Aadhaar Card Number</label>
                        <div className="aadhaar-input-wrapper">
                          <input
                            type="text"
                            inputMode="numeric"
                            maxLength={12}
                            placeholder="0000 0000 0000"
                            style={{ fontSize: '1.25rem', letterSpacing: '0.1em', textAlign: 'center' }}
                            required
                            value={signupForm.aadhaar}
                            onChange={(e) => {
                              const normalized = e.target.value.replace(/\D/g, '').slice(0, 12);
                              setSignupForm((prev) => ({ ...prev, aadhaar: normalized }));
                              setAadhaarChallengeId('');
                              setAadhaarVerificationToken('');
                              setAadhaarMasked('');
                              setOtpDigits(['', '', '', '', '', '']);
                            }}
                          />
                        </div>
                        <p className="input-hint">Your data is encrypted and never stored on our servers.</p>
                      </div>

                      <div className="signup-actions-row" style={{ marginTop: 'auto' }}>
                        <button type="button" className="btn" onClick={() => setSignupStep('details')}>
                          <span className="btn-label">Back</span>
                        </button>
                        <button
                          type="button"
                          className="primary"
                          onClick={onRequestAadhaarOtp}
                          disabled={aadhaarOtpSending || !signupForm.aadhaar || signupForm.aadhaar.length < 12}
                        >
                          <span className="btn-label">{aadhaarOtpSending ? 'Sending OTP...' : 'Send OTP'}</span>
                        </button>
                      </div>
                    </section>

                    {/* STEP 3: OTP VERIFICATION */}
                    <section
                      className="signup-step-panel"
                      style={{ display: signupStep === 'otp' ? 'flex' : 'none' }}
                    >
                      <header className="step-header">
                        <h3>Secure Check</h3>
                        <p>Enter the 6-digit code sent to your linked mobile.</p>
                      </header>

                      <div className="otp-container" style={{ margin: '32px 0' }}>
                        <div className="otp-inputs">
                          {otpDigits.map((digit, index) => (
                            <input
                              key={`otp-${index}`}
                              ref={(el) => { otpInputRefs.current[index] = el; }}
                              type="text"
                              inputMode="numeric"
                              maxLength={1}
                              autoComplete={index === 0 ? 'one-time-code' : 'off'}
                              placeholder="-"
                              value={digit}
                              onChange={(e) => onOtpDigitChange(index, e.target.value)}
                              onKeyDown={(e) => onOtpDigitKeyDown(index, e)}
                            />
                          ))}
                        </div>

                        <div style={{ textAlign: 'center', marginTop: '16px' }}>
                          {aadhaarVerificationToken ? (
                            <span className="text-success" style={{ fontWeight: '600', fontSize: '0.875rem' }}>
                              ✅ Aadhaar Verified ({aadhaarMasked})
                            </span>
                          ) : (
                            <button
                              type="button"
                              className="auth-link"
                              style={{ fontSize: '0.8125rem' }}
                              onClick={onRequestAadhaarOtp}
                              disabled={aadhaarOtpSending}
                            >
                              Didn't receive code? Resend
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="signup-actions-row">
                        <button type="button" className="btn" onClick={() => setSignupStep('aadhaar')}>
                          <span className="btn-label">Back</span>
                        </button>
                        {!aadhaarVerificationToken && (
                          <button
                            type="button"
                            className="primary"
                            onClick={onVerifyAadhaarOtp}
                            disabled={aadhaarOtpVerifying || !aadhaarChallengeId}
                          >
                            <span className="btn-label">{aadhaarOtpVerifying ? 'Verifying...' : 'Verify & Continue'}</span>
                          </button>
                        )}
                      </div>

                      {aadhaarVerificationToken && (
                        <button
                          className="primary success-pulse"
                          type="submit"
                          style={{ marginTop: '12px', background: 'var(--success)', borderColor: 'var(--success)' }}
                        >
                          <span className="btn-label">Complete Registration</span>
                        </button>
                      )}
                    </section>
                  </div>
                </div>

                <footer className="auth-footer" style={{ marginTop: '16px', fontSize: '0.8125rem', textAlign: 'center' }}>
                  <span style={{ color: 'var(--text-muted)' }}>Have an account? </span>
                  <button type="button" className="auth-link" onClick={() => setAuthTab('user-login')}>
                    Sign in
                  </button>
                </footer>
              </form>
            )}

            {tab === 'admin-login' && (
              <form className="auth-form" onSubmit={onAdminLogin}>
                <label>Admin username</label>
                <input
                  type="text"
                  placeholder="Username"
                  required
                  value={adminForm.username}
                  onChange={(e) => setAdminForm((prev) => ({ ...prev, username: e.target.value }))}
                />

                <label>Admin password</label>
                <input
                  type="password"
                  placeholder="••••••••"
                  required
                  value={adminForm.password}
                  onChange={(e) => setAdminForm((prev) => ({ ...prev, password: e.target.value }))}
                />

                <button className="primary danger" type="submit">Authenticate</button>

                <footer className="auth-footer" style={{ marginTop: '16px', fontSize: '0.8125rem', textAlign: 'center' }}>
                  <button type="button" className="auth-link" onClick={() => setAuthTab('user-login')}>
                    Back
                  </button>
                </footer>
              </form>
            )}
          </section>
        </div>
      </main>
    );
  }

  return (
    <div className="app-root">
      {loading ? (
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh', color: 'var(--text-muted)' }}>
          Loading session...
        </div>
      ) : me ? (
        renderAuthenticatedView()
      ) : (
        authView()
      )}

      {message && <div className="alert ok">{message}</div>}
      {error && <div className="alert err">{error}</div>}
    </div>
  );
}

export default App;
