'use strict';

import { dbGet, dbPut, dbDelete, dbGetAll, getMeta, setMeta, deleteMeta, migrateLegacyKeys } from './js/db.js';
import {
  additionalData,
  base64ToBytes,
  bytesToBase64,
  canonicalChatId,
  canonicalUuid,
  constantTimeEqualBytes,
  createDeviceKeyEntry,
  createKeyBackup,
  decodeMessagePayload,
  decryptBytes,
  directChatId,
  encodeFilePayload,
  encodeTextPayload,
  encryptBytes,
  exportAesKeyBytes,
  fileAdditionalData,
  formatFingerprint,
  hydrateDeviceKeyEntry,
  importAesKeyBytes,
  importPublicKey,
  randomId,
  restoreKeyBackup,
  sha256HexBytes,
  unwrapAesKeyBytes,
  wrapAesKeyForDevices,
  wrapRawAesKey
} from './js/crypto.js';

const DEFAULT_API_URL = window.location.origin.startsWith('http') ? window.location.origin : 'http://127.0.0.1:5173';
const MAX_MESSAGE_CHARS = 4000;
const MAX_FILE_BYTES = 25 * 1024 * 1024;
const KEYBOARD_MIN_VIEWPORT_SHRINK_PX = 120;
const NOTICE_SUCCESS_TIMEOUT_MS = 4200;
const NOTICE_ERROR_TIMEOUT_MS = 6500;
const DECRYPTION_FAILURE_TEXT = 'Не удалось расшифровать сообщение';
const COMMON_PASSWORDS = new Set(['password', 'qwerty123', '1234567890', 'password123', 'admin123', 'Str0ng!Pass_26']);
const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'org.nz',
  'co.jp', 'or.jp', 'ne.jp', 'com.br', 'com.cn', 'net.cn', 'org.cn', 'com.ru', 'net.ru', 'org.ru'
]);

const state = {
  apiUrl: DEFAULT_API_URL,
  accessToken: null,
  tokenExpiresAt: 0,
  refreshTimer: null,
  refreshPromise: null,
  user: null,
  deviceId: null,
  deviceName: '',
  deviceKey: null,
  users: [],
  usersCursor: null,
  usersQuery: '',
  userDirectory: new Map(),
  userLookupQueue: [],
  userLookupProcessing: false,
  directPeerResolutionPromise: null,
  directPeerResolutionSignature: '',
  unresolvedUserIds: new Set(),
  chats: [],
  activeChatId: null,
  activePeerId: null,
  activeMembers: [],
  messages: {},
  cursors: {},
  hasMore: {},
  plaintext: {},
  fileMeta: {},
  fileKeys: {},
  replyTo: {},
  replyTarget: null,
  pending: new Map(),
  online: new Set(),
  ws: null,
  wsAuthenticated: false,
  wsManualClose: false,
  wsBackoff: 1000,
  wsPingTimer: null,
  wsReconnectTimer: null,
  wsConnectTimeout: null,
  wsConnectionId: 0,
  lastSeq: 0,
  syncPromise: null,
  keyWarnings: {},
  devices: [],
  backupChoices: new Map(),
  backupListLoaded: false,
  backupListLoading: false,
  backupRestoreInProgress: false,
  capabilities: { admin: false, auditor: false },
  pushSubscription: null,
  searchMatches: [],
  searchIndex: -1,
  sideView: 'chats'
};

const viewportFrame = { media: null, raf: 0 };
let noticeTimer = null;
const els = {};
const ids = [
  'connectionBanner', 'notice', 'bootView', 'authView', 'appView', 'connectionStatus', 'httpStatus', 'wsStatus',
  'loginForm', 'loginUsername', 'loginPassword', 'loginNewDevice', 'loginError', 'registerForm', 'registerUsername',
  'registerPassword', 'registerConsent', 'registerError', 'policyLink', 'policyDialog', 'closePolicyButton',
  'currentUsername', 'currentDevice', 'userAvatar', 'logoutButton', 'adminTab', 'chatsPanel', 'usersPanel',
  'devicesPanel', 'settingsPanel', 'adminPanel', 'newChatButton', 'chatSearch', 'chatList', 'userSearch', 'userList',
  'createGroupSideButton', 'moreUsersButton', 'refreshDevicesButton', 'devicesList', 'notificationsToggle', 'pushStatus',
  'deleteKeysOnLogout', 'backupPassword', 'createBackupButton', 'restoreBackupButton',
  'deleteBackupButton', 'backupStatus', 'refreshBackupsButton', 'backupList', 'backupListStatus',
  'currentPassword', 'newPassword', 'changePasswordButton', 'passwordStatus', 'themeLightButton', 'themeDarkButton',
  'exportDataButton', 'deleteAccountButton', 'privacyStatus', 'refreshAdminButton', 'adminUsers', 'auditEventType',
  'auditRequestId', 'loadAuditButton', 'verifyAuditButton', 'loadMetricsButton', 'auditOutput', 'auditList',
  'chatPane', 'welcomeScreen', 'chatBackButton', 'chatAvatar', 'chatTitle', 'chatMeta', 'chatFingerprint',
  'searchMessagesButton', 'muteChatButton', 'groupInfoButton',
  'keyWarning', 'keyWarningText', 'trustKeysButton', 'messageSearchBar', 'messageSearch', 'searchStatus', 'messages',
  'composerForm', 'fileInput', 'attachmentButton', 'messageInput', 'charCounter', 'convertLongButton',
  'sendButton', 'replyBar', 'replyBarAuthor', 'replyBarText', 'cancelReplyButton',
  'groupDialog', 'groupForm', 'groupName', 'groupMembers', 'groupError', 'cancelGroupButton',
  'detailsPane'
];

document.addEventListener('DOMContentLoaded', init);

function init() {
  cacheElements();
  bindEvents();
  initTheme();
  initViewportFrame();
  setAuthTab('login');
  void checkHealth();
  void navigator.serviceWorker?.register('/sw.js').catch(() => null);
  navigator.serviceWorker?.addEventListener('message', event => {
    if (event.data?.type !== 'push-notification') return;
    const payload = event.data.payload || {};
    notifyUser(payload.body || payload.title || 'Новое сообщение', payload.chat_id || null, false, payload.message_id || null);
  });
  void restoreSession().catch(error => {
    console.error(error);
    clearSessionMemory();
    renderAuthVisibility();
    setNotice('Не удалось восстановить локальную сессию. Выполните вход заново.', true);
  });
}

function cacheElements() {
  for (const id of ids) els[id] = document.getElementById(id);
}

function bindEvents() {
  const authTabs = [...document.querySelectorAll('.auth-tab')];
  authTabs.forEach((button, index) => {
    button.addEventListener('click', () => setAuthTab(button.dataset.authTab));
    button.addEventListener('keydown', event => {
      if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
      event.preventDefault();
      const next = authTabs[(index + (event.key === 'ArrowRight' ? 1 : authTabs.length - 1)) % authTabs.length];
      setAuthTab(next.dataset.authTab);
      next.focus();
    });
  });
  document.querySelectorAll('[data-welcome-action]').forEach(button => {
    button.addEventListener('click', () => openWelcomeAction(button.dataset.welcomeAction));
  });
  els.loginForm.addEventListener('submit', event => void login(event));
  els.registerForm.addEventListener('submit', event => void register(event));
  els.policyLink.addEventListener('click', () => { if (!els.policyDialog.open) els.policyDialog.showModal(); });
  els.closePolicyButton.addEventListener('click', () => els.policyDialog.close());
  els.logoutButton.addEventListener('click', () => void logout());
  document.querySelectorAll('.side-tab').forEach(button => button.addEventListener('click', () => setSideView(button.dataset.side)));
  els.chatSearch.addEventListener('input', () => renderChats());
  els.userSearch.addEventListener('input', debounce(() => void searchUsers(), 250));
  els.moreUsersButton.addEventListener('click', () => void loadUsers(false));
  els.newChatButton.addEventListener('click', openNewChatPanel);
  els.createGroupSideButton.addEventListener('click', openGroupDialog);
  els.groupForm.addEventListener('submit', event => void createGroup(event));
  els.cancelGroupButton.addEventListener('click', () => els.groupDialog.close());
  els.chatBackButton.addEventListener('click', closeChatView);
  els.searchMessagesButton.addEventListener('click', toggleMessageSearch);
  els.chatFingerprint.addEventListener('click', () => void openEncryptionDetails());
  els.muteChatButton.addEventListener('click', () => void toggleMute());
  els.groupInfoButton.addEventListener('click', () => void openGroupDetails());
  els.trustKeysButton.addEventListener('click', () => void trustChangedKeys());
  els.messages.addEventListener('scroll', () => void maybeLoadOlder());
  initMessageMenu();
  els.composerForm.addEventListener('submit', event => void sendCurrentMessage(event));
  els.messageInput.addEventListener('input', updateComposer);
  els.messageInput.addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      els.composerForm.requestSubmit();
    }
    if (event.key === 'Escape' && state.replyTarget) cancelReply();
  });
  els.cancelReplyButton.addEventListener('click', () => {
    cancelReply();
    els.messageInput.focus();
  });
  els.attachmentButton.addEventListener('click', () => els.fileInput.click());
  els.fileInput.addEventListener('change', () => void sendSelectedFile());
  els.convertLongButton.addEventListener('click', () => void sendLongTextAsFile());
  els.messageSearch.addEventListener('input', debounce(searchLocalMessages, 250));
  els.refreshDevicesButton.addEventListener('click', () => void loadDevices(true));
  els.notificationsToggle.addEventListener('change', () => void setPushEnabled(els.notificationsToggle.checked));
  els.themeLightButton.addEventListener('click', () => applyTheme('light'));
  els.themeDarkButton.addEventListener('click', () => applyTheme('dark'));
  els.createBackupButton.addEventListener('click', () => void createBackup());
  els.restoreBackupButton.addEventListener('click', () => void startSelectedBackupRestore());
  els.refreshBackupsButton.addEventListener('click', () => void refreshBackupList(true));
  els.deleteBackupButton.addEventListener('click', () => void deleteBackup());
  els.changePasswordButton.addEventListener('click', () => void changePassword());
  els.exportDataButton.addEventListener('click', () => void exportData());
  els.deleteAccountButton.addEventListener('click', () => void deleteAccount());
  els.refreshAdminButton.addEventListener('click', () => void loadAdminUsers(true));
  els.loadAuditButton.addEventListener('click', () => void loadAudit(true));
  els.verifyAuditButton.addEventListener('click', () => void verifyAudit());
  els.loadMetricsButton.addEventListener('click', () => void loadMetrics());
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) markActiveChatRead();
  });
  window.addEventListener('online', () => connectWs());
}

function initViewportFrame() {
  if (!window.visualViewport) return;
  viewportFrame.media = window.matchMedia('(max-width: 980px)');
  window.visualViewport.addEventListener('resize', scheduleViewportFrameUpdate, { passive: true });
  window.visualViewport.addEventListener('scroll', scheduleViewportFrameUpdate, { passive: true });
  window.addEventListener('resize', scheduleViewportFrameUpdate, { passive: true });
  document.addEventListener('focusin', scheduleViewportFrameUpdate);
  document.addEventListener('focusout', scheduleViewportFrameUpdate);
  if (typeof viewportFrame.media.addEventListener === 'function') viewportFrame.media.addEventListener('change', scheduleViewportFrameUpdate);
  else viewportFrame.media.addListener(scheduleViewportFrameUpdate);
  updateViewportFrame();
}

function scheduleViewportFrameUpdate() {
  if (viewportFrame.raf) return;
  viewportFrame.raf = requestAnimationFrame(() => {
    viewportFrame.raf = 0;
    updateViewportFrame();
  });
}

function updateViewportFrame() {
  const viewport = window.visualViewport;
  if (!viewport) return;
  const shrink = window.innerHeight - viewport.height;
  const active = Boolean(viewportFrame.media?.matches) &&
    (viewport.scale || 1) <= 1.02 &&
    shrink >= KEYBOARD_MIN_VIEWPORT_SHRINK_PX;
  document.body.classList.toggle('keyboard-open', active);
  const rootStyle = document.documentElement.style;
  if (!active) {
    rootStyle.removeProperty('--visual-viewport-height');
    rootStyle.removeProperty('--visual-viewport-page-left');
    rootStyle.removeProperty('--visual-viewport-page-top');
    rootStyle.removeProperty('--visual-viewport-offset-left');
    rootStyle.removeProperty('--visual-viewport-offset-top');
    return;
  }
  rootStyle.setProperty('--visual-viewport-height', `${Math.max(0, viewport.height)}px`);
  rootStyle.setProperty('--visual-viewport-page-left', `${Math.max(0, viewport.pageLeft)}px`);
  rootStyle.setProperty('--visual-viewport-page-top', `${Math.max(0, viewport.pageTop)}px`);
  rootStyle.setProperty('--visual-viewport-offset-left', `${Math.max(0, viewport.offsetLeft)}px`);
  rootStyle.setProperty('--visual-viewport-offset-top', `${Math.max(0, viewport.offsetTop)}px`);
}

function setAuthTab(tab) {
  const loginActive = tab !== 'register';
  document.querySelectorAll('.auth-tab').forEach(button => {
    const active = button.dataset.authTab === (loginActive ? 'login' : 'register');
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  });
  els.loginForm.hidden = !loginActive;
  els.registerForm.hidden = loginActive;
}

function openWelcomeAction(action) {
  if (action === 'users') openNewChatPanel();
  else if (action === 'settings') setSideView('settings');
  else if (action === 'group') openGroupDialog();
}

function openNewChatPanel() {
  setSideView('users');
  requestAnimationFrame(() => els.userSearch.focus());
}

function initTheme() {
  let stored = 'light';
  try { stored = localStorage.getItem('amini-theme') || 'light'; } catch { stored = 'light'; }
  applyTheme(stored === 'dark' ? 'dark' : 'light', false);
}

function applyTheme(theme, persist = true) {
  const dark = theme === 'dark';
  document.body.classList.toggle('dark-theme', dark);
  els.themeLightButton.classList.toggle('active', !dark);
  els.themeDarkButton.classList.toggle('active', dark);
  els.themeLightButton.setAttribute('aria-pressed', String(!dark));
  els.themeDarkButton.setAttribute('aria-pressed', String(dark));
  if (!persist) return;
  try { localStorage.setItem('amini-theme', dark ? 'dark' : 'light'); } catch { /* предпочтение темы не критично */ }
}

function normalizeApiUrl(value) {
  let raw = String(value || '').trim().replace(/\/+$/, '');
  if (!raw) raw = DEFAULT_API_URL;
  if (!/^https?:\/\//i.test(raw)) raw = `http://${raw}`;
  const url = new URL(raw);
  const path = url.pathname === '/' ? '' : url.pathname.replace(/\/+$/, '');
  return `${url.origin}${path}`;
}

function isIpHostname(hostname) {
  const value = String(hostname || '').toLowerCase();
  return /^\d+\.\d+\.\d+\.\d+$/.test(value) || value.includes(':');
}

function isLoopbackHostname(hostname) {
  const value = String(hostname || '').toLowerCase();
  return value === 'localhost' || value.endsWith('.localhost') || value.startsWith('127.') || value === '::1' || value === '[::1]';
}

function approximateSiteKey(hostname) {
  const value = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!value || isIpHostname(value) || value === 'localhost' || value.endsWith('.localhost')) return value;
  const parts = value.split('.').filter(Boolean);
  if (parts.length <= 2) return value;
  const suffix2 = parts.slice(-2).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(suffix2) && parts.length >= 3) return parts.slice(-3).join('.');
  return suffix2;
}

function apiEndpointProblem(value = state.apiUrl) {
  let target;
  try {
    target = new URL(normalizeApiUrl(value));
  } catch {
    return null;
  }
  const current = new URL(window.location.origin);
  if (target.protocol === 'http:' && !isLoopbackHostname(target.hostname)) {
    return {
      code: 'INSECURE_HTTP_ENDPOINT',
      message: `Frontend открыт по HTTP вне loopback (${target.origin}). Backend ставит Secure refresh-cookie, поэтому браузер не будет отправлять её по обычному HTTP. Используйте HTTPS или loopback same-origin proxy.`
    };
  }
  if (target.origin === current.origin) return null;
  const sameSite = target.protocol === current.protocol && approximateSiteKey(target.hostname) === approximateSiteKey(current.hostname);
  if (!sameSite) {
    return {
      code: 'CROSS_SITE_ENDPOINT',
      message: `API endpoint ${target.origin} является cross-site для этой страницы (${current.origin}). Из-за SameSite=Strict браузер не отправит amini_refresh, и refresh вернёт TOKEN_MISSING. Frontend должен проксировать API через собственный same-origin endpoint.`
    };
  }
  return null;
}

function incompatibleApiEndpointError() {
  const problem = apiEndpointProblem();
  if (!problem) return null;
  const error = new Error(problem.message);
  error.code = 'API_ENDPOINT_INCOMPATIBLE';
  return error;
}

function assertCompatibleApiEndpoint() {
  const error = incompatibleApiEndpointError();
  if (error) throw error;
}

function debounce(fn, ms) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

function node(tag, className = '', text = undefined) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function makeButton(text, onClick, className = '') {
  const button = node('button', className, text);
  button.type = 'button';
  button.addEventListener('click', onClick);
  return button;
}

function avatarColor(seed) {
  const text = String(seed || 'A');
  let hash = 0;
  for (const char of text) hash = ((hash << 5) - hash + char.codePointAt(0)) | 0;
  return `hsl(${Math.abs(hash) % 360} 62% 38%)`;
}

function makeItemAvatar(label, online = null) {
  const wrapper = node('span', 'avatar-wrapper');
  const avatar = node('span', 'avatar item-avatar', String(label || 'A').trim().slice(0, 1).toUpperCase() || 'A');
  avatar.style.background = avatarColor(label);
  wrapper.append(avatar);
  if (online !== null) wrapper.append(node('span', `presence-indicator${online ? ' online' : ''}`));
  return wrapper;
}

function setNotice(text, isError = false) {
  clearTimeout(noticeTimer);
  noticeTimer = null;
  els.notice.textContent = text || '';
  els.notice.classList.toggle('error', Boolean(text && isError));
  if (!text) return;
  noticeTimer = setTimeout(() => {
    els.notice.textContent = '';
    els.notice.classList.remove('error');
    noticeTimer = null;
  }, isError ? NOTICE_ERROR_TIMEOUT_MS : NOTICE_SUCCESS_TIMEOUT_MS);
}

function showError(error, target = null) {
  console.error(error);
  let message = error?.message || String(error);
  if (error?.status === 429 && error.retryAfter) message += `. Повторите через ${error.retryAfter} с.`;
  if (target) target.textContent = message;
  else setNotice(message, true);
}

function itemsOf(data, ...keys) {
  if (Array.isArray(data)) return data;
  for (const key of keys) if (Array.isArray(data?.[key])) return data[key];
  return [];
}

function normalizeUserId(value) {
  const text = String(value || '').trim().toLowerCase();
  if (!text) return '';
  try {
    return canonicalUuid(text, 'user_id');
  } catch {
    return text;
  }
}

function normalizeUser(raw) {
  const source = raw || {};
  return {
    ...source,
    id: normalizeUserId(source.id || source.user_id || source.user?.id),
    username: source.username || source.user?.username || ''
  };
}

function looksLikeUuid(value) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(value || ''));
}

function rememberUsers(users) {
  for (const raw of users || []) {
    const user = normalizeUser(raw);
    if (user.id && user.username) state.userDirectory.set(user.id, user.username);
  }
}

function knownUsernameById(userId) {
  const normalized = normalizeUserId(userId);
  if (!normalized) return '';
  if (normalized === normalizeUserId(state.user?.id) && state.user?.username) return state.user.username;
  return state.userDirectory.get(normalized) ||
    state.users.find(user => normalizeUserId(user.id) === normalized)?.username ||
    state.activeMembers.find(member => member.user_id === normalized)?.username ||
    '';
}

function resolveUsernames(userIds) {
  const ids = [...new Set((userIds || []).map(normalizeUserId).filter(Boolean))];
  const missing = ids.filter(id => !knownUsernameById(id) && !state.unresolvedUserIds.has(id));
  if (!missing.length) return Promise.resolve(false);
  const promise = new Promise((resolve, reject) => {
    state.userLookupQueue.push({ ids: new Set(missing), resolve, reject });
  });
  void processUserLookupQueue();
  return promise;
}

async function processUserLookupQueue() {
  if (state.userLookupProcessing) return;
  state.userLookupProcessing = true;
  try {
    while (state.userLookupQueue.length) {
      const batch = state.userLookupQueue.splice(0);
      const ids = new Set(batch.flatMap(task => [...task.ids]));
      try {
        await scanUsersForLookup(ids);
        for (const task of batch) task.resolve([...task.ids].some(id => knownUsernameById(id)));
      } catch (error) {
        for (const task of batch) task.reject(error);
      }
    }
  } finally {
    state.userLookupProcessing = false;
  }
}

async function scanUsersForLookup(ids) {
  const missingIds = () => [...ids].filter(id => !knownUsernameById(id) && !state.unresolvedUserIds.has(id));
  const seenCursors = new Set();
  let cursor = null;
  while (missingIds().length && state.accessToken) {
    const query = new URLSearchParams({ limit: '50' });
    if (cursor) query.set('cursor', cursor);
    const data = await api(`/users?${query}`);
    rememberUsers(itemsOf(data, 'items', 'users'));
    cursor = data.next_cursor || null;
    if (!cursor) {
      for (const id of missingIds()) state.unresolvedUserIds.add(id);
      break;
    }
    if (seenCursors.has(cursor)) throw new Error('Сервер вернул повторяющийся cursor пользователей');
    seenCursors.add(cursor);
  }
}

function formatTime(value) {
  const date = typeof value === 'number' ? new Date(value) : new Date(value || Date.now());
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
}

function escapeId(value) {
  return CSS.escape(String(value));
}

async function checkHealth() {
  els.httpStatus.textContent = 'HTTP: проверка…';
  try {
    const response = await fetch(`${state.apiUrl}/healthz`, { credentials: 'include' });
    els.httpStatus.textContent = response.ok ? 'HTTP: ok' : `HTTP: ошибка ${response.status}`;
  } catch {
    els.httpStatus.textContent = 'HTTP: недоступен';
  }
}

class ApiError extends Error {
  constructor(status, payload, raw = '') {
    super(payload?.error?.message || raw || `HTTP ${status}`);
    this.status = status;
    this.code = payload?.error?.code || 'HTTP_ERROR';
    this.details = payload?.error?.details || [];
    this.requestId = payload?.error?.request_id;
  }
}

async function parseResponse(response, responseType) {
  if (response.status === 204) return {};
  if (!response.ok) {
    const raw = await response.text();
    let payload = null;
    try { payload = raw ? JSON.parse(raw) : null; } catch { payload = null; }
    const error = new ApiError(response.status, payload, raw);
    error.retryAfter = response.headers.get('retry-after');
    throw error;
  }
  if (responseType === 'blob') return response.blob();
  if (responseType === 'text') return response.text();
  const raw = await response.text();
  return raw ? JSON.parse(raw) : {};
}

async function api(path, { method = 'GET', body, auth = true, retry = true, responseType = 'json' } = {}) {
  const headers = {};
  let requestBody;
  if (body instanceof FormData) requestBody = body;
  else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    requestBody = JSON.stringify(body);
  }
  if (auth && state.accessToken) headers.Authorization = `Bearer ${state.accessToken}`;

  try {
    const response = await fetch(`${state.apiUrl}${path}`, {
      method,
      headers,
      body: requestBody,
      credentials: 'include'
    });
    return await parseResponse(response, responseType);
  } catch (error) {
    if (auth && retry && error instanceof ApiError && error.status === 401 && error.code === 'TOKEN_EXPIRED') {
      try {
        await refreshAccessToken();
      } catch (refreshError) {
        handleRefreshFailure(refreshError);
        throw refreshError;
      }
      return api(path, { method, body, auth, retry: false, responseType });
    }
    throw error;
  }
}

function accessTokenClaims(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || !parts[1]) throw new Error('Access token не является JWT');
  const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - base64.length % 4) % 4);
  try {
    return JSON.parse(new TextDecoder().decode(base64ToBytes(padded)));
  } catch {
    throw new Error('Не удалось разобрать claims access token');
  }
}

function assertAccessTokenIdentity(token, userId, deviceId) {
  const claims = accessTokenClaims(token);
  const tokenUserId = canonicalUuid(claims.sub, 'JWT sub');
  const tokenDeviceId = canonicalUuid(claims.did, 'JWT did');
  if (tokenUserId !== canonicalUuid(userId, 'user_id') || tokenDeviceId !== canonicalUuid(deviceId, 'device_id')) {
    throw new Error('Access token не соответствует активным пользователю или устройству');
  }
}

function setAccessToken(data) {
  state.accessToken = data.access_token;
  const expiresIn = Number(data.expires_in || 900);
  state.tokenExpiresAt = Date.now() + expiresIn * 1000;
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => {
    refreshAccessToken().catch(error => handleRefreshFailure(error));
  }, Math.max(15000, (expiresIn - 60) * 1000));
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function withLocalRefreshLock(lockName, operation) {
  const key = `amini.refreshLock:${lockName}`;
  const ownerToken = randomId();
  let acquired = false;
  while (!acquired) {
    const now = Date.now();
    let owner = null;
    try { owner = JSON.parse(localStorage.getItem(key) || 'null'); } catch { owner = null; }
    if (!owner?.expiresAt || owner.expiresAt <= now) {
      try {
        localStorage.setItem(key, JSON.stringify({ token: ownerToken, expiresAt: now + 45000 }));
        const confirmed = JSON.parse(localStorage.getItem(key) || 'null');
        acquired = confirmed?.token === ownerToken;
      } catch {
        break;
      }
    }
    if (!acquired) await sleep(50 + Math.random() * 100);
  }
  if (!acquired) return operation();
  try {
    return await operation();
  } finally {
    try {
      const current = JSON.parse(localStorage.getItem(key) || 'null');
      if (current?.token === ownerToken) localStorage.removeItem(key);
    } catch { /* блокировка сама истечёт */ }
  }
}

async function withRefreshLock(operation) {
  const lockName = `amini-refresh:${state.apiUrl}`;
  if (navigator.locks?.request) return navigator.locks.request(lockName, operation);
  return withLocalRefreshLock(lockName, operation);
}

function refreshMarkerKey() {
  return `refreshInProgress:${state.apiUrl}`;
}

async function refreshAccessToken() {
  assertCompatibleApiEndpoint();
  if (state.refreshPromise) return state.refreshPromise;
  state.refreshPromise = (async () => withRefreshLock(async () => {
    const markerKey = refreshMarkerKey();
    if (await getMeta(markerKey)) {
      throw new Error('Предыдущий refresh был прерван до получения ответа. Старая refresh-cookie больше не используется.');
    }
    await setMeta(markerKey, { id: randomId(), startedAt: Date.now() });
    const response = await fetch(`${state.apiUrl}/auth/refresh`, {
      method: 'POST',
      credentials: 'include'
    });
    const data = await parseResponse(response, 'json');
    await deleteMeta(markerKey);
    try {
      assertAccessTokenIdentity(data.access_token, state.user?.id, state.deviceId);
    } catch (error) {
      await deleteMeta('sessionProfile');
      clearSessionMemory();
      renderAuthVisibility();
      setNotice('Refresh вернул сессию другого пользователя или устройства. Выполните вход заново.', true);
      throw error;
    }
    setAccessToken(data);
    if (state.wsAuthenticated) sendWs('reauth', { token: state.accessToken });
    return data;
  }))().finally(() => {
    state.refreshPromise = null;
  });
  return state.refreshPromise;
}

function refreshFailureMessage(error) {
  if (error?.code === 'API_ENDPOINT_INCOMPATIBLE') return error.message;
  const requestId = error instanceof ApiError && error.requestId ? ` request_id: ${error.requestId}` : '';
  if (error instanceof ApiError && error.code === 'TOKEN_MISSING') {
    return `Backend не получил refresh-cookie (TOKEN_MISSING). Проверьте конфигурацию same-origin proxy и обратитесь к администратору сервиса.${requestId}`;
  }
  if (error instanceof ApiError && [401, 403].includes(error.status)) {
    return `Сессия истекла, войдите снова.${requestId}`;
  }
  return 'Не удалось безопасно обновить сессию. Повторное использование старой refresh-cookie запрещено, войдите снова.';
}

function handleRefreshFailure(error) {
  if (!state.accessToken) return;
  clearSessionMemory();
  void deleteMeta('sessionProfile');
  renderAuthVisibility();
  setNotice(refreshFailureMessage(error), true);
}

function validatePassword(password, username = '') {
  const errors = [];
  const specials = '!@#$%^&*()_+-=.,?';
  if (password.length < 10 || password.length > 64) errors.push('длина должна быть 10–64 символа');
  if (!/[a-z]/.test(password)) errors.push('нужна строчная латинская буква');
  if (!/[A-Z]/.test(password)) errors.push('нужна прописная латинская буква');
  if (!/\d/.test(password)) errors.push('нужна цифра');
  if (![...password].some(char => specials.includes(char))) errors.push('нужен спецсимвол');
  if (![...password].every(char => /[A-Za-z0-9]/.test(char) || specials.includes(char))) errors.push('есть недопустимые символы');
  if (username && password.toLowerCase() === username.toLowerCase()) errors.push('пароль не должен совпадать с username');
  if (COMMON_PASSWORDS.has(password)) errors.push('пароль слишком распространён');
  return errors;
}

function validateUsername(username) {
  return /^[A-Za-z0-9_.-]{3,50}$/.test(username) && /[A-Za-z]/.test(username);
}

async function register(event) {
  event.preventDefault();
  els.registerError.textContent = '';
  const username = els.registerUsername.value.trim();
  const password = els.registerPassword.value;
  if (!validateUsername(username)) {
    els.registerUsername.classList.add('invalid-input');
    els.registerError.textContent = 'Username: 3–50 символов, латиница, цифры, _, -, .; минимум одна буква';
    return;
  }
  els.registerUsername.classList.toggle('invalid-input', !validateUsername(username));
  els.registerPassword.classList.remove('invalid-input');
  const passwordErrors = validatePassword(password, username);
  if (passwordErrors.length) {
    els.registerPassword.classList.add('invalid-input');
    els.registerError.textContent = passwordErrors.join('; ');
    return;
  }
  if (!els.registerConsent.checked) {
    els.registerError.textContent = 'Необходимо согласие на обработку персональных данных';
    return;
  }
  try {
    assertCompatibleApiEndpoint();
    await api('/register', {
      method: 'POST',
      auth: false,
      body: {
        username,
        password,
        consent: { accepted: true, policy_version: '1.0' }
      }
    });
    els.registerPassword.value = '';
    els.loginUsername.value = username;
    setAuthTab('login');
    setNotice('Регистрация завершена. Теперь войдите в систему.');
  } catch (error) {
    showError(error, els.registerError);
  }
}

function detectDeviceName() {
  const ua = navigator.userAgent;
  const browser = ua.includes('Firefox') ? 'Firefox' : ua.includes('Edg') ? 'Edge' : ua.includes('Chrome') ? 'Chrome' : ua.includes('Safari') ? 'Safari' : 'Browser';
  const os = ua.includes('Windows') ? 'Windows' : ua.includes('Android') ? 'Android' : ua.includes('iPhone') || ua.includes('iPad') ? 'iOS' : ua.includes('Mac') ? 'macOS' : 'Linux';
  return `${browser} / ${os}`;
}

async function login(event) {
  event.preventDefault();
  els.loginError.textContent = '';
  const username = els.loginUsername.value.trim();
  const password = els.loginPassword.value;
  try {
    await performLogin(username, password);
  } catch (error) {
    showError(error, els.loginError);
  }
}

async function findReusableDeviceProfile(usernameNormalized) {
  const rows = await dbGetAll('meta');
  return rows
    .filter(row => row?.usernameNormalized === usernameNormalized && row.userId && row.deviceId)
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))[0] || null;
}

async function migrateServerScopedState(oldServer, newServer, userId, deviceId) {
  if (!oldServer || oldServer === newServer) return;
  for (const entry of await dbGetAll('keyVersions')) {
    if (entry.deviceId === deviceId && (!entry.userId || entry.userId === userId) && entry.server === oldServer) {
      await dbPut('keyVersions', { ...entry, server: newServer });
    }
  }
  const oldTrustPrefix = `${oldServer}|${userId}|${deviceId}|`;
  const newTrustPrefix = `${newServer}|${userId}|${deviceId}|`;
  for (const entry of await dbGetAll('trust')) {
    if (!String(entry.id || '').startsWith(oldTrustPrefix)) continue;
    const suffix = entry.id.slice(oldTrustPrefix.length);
    await dbPut('trust', { ...entry, id: `${newTrustPrefix}${suffix}`, server: newServer });
    await dbDelete('trust', entry.id);
  }
  for (const entry of await dbGetAll('texts')) {
    if (entry.server !== oldServer || entry.userId !== userId || entry.deviceId !== deviceId) continue;
    await dbPut('texts', {
      ...entry,
      id: `${newServer}|${userId}|${deviceId}|${entry.messageId}`,
      server: newServer
    });
    await dbDelete('texts', entry.id);
  }
  for (const entry of await dbGetAll('pending')) {
    if (entry.server === oldServer && entry.userId === userId && entry.deviceId === deviceId) {
      await dbPut('pending', { ...entry, server: newServer });
    }
  }
  const oldSeq = await getMeta(`lastSeq:${oldServer}:${userId}:${deviceId}`);
  const newSeqKey = `lastSeq:${newServer}:${userId}:${deviceId}`;
  if (oldSeq !== undefined && oldSeq !== null && !(await getMeta(newSeqKey))) await setMeta(newSeqKey, oldSeq);
}

async function performLogin(username, password) {
  assertCompatibleApiEndpoint();
  await migrateLegacyKeys();
  const usernameNormalized = username.trim().toLowerCase();
  const profileKey = deviceProfileKey(usernameNormalized);
  const exactProfile = await getMeta(profileKey);
  const storedProfile = exactProfile || await findReusableDeviceProfile(usernameNormalized);
  const migrationSource = !exactProfile && storedProfile?.server && storedProfile.server !== state.apiUrl ? storedProfile : null;
  const useStoredDevice = Boolean(storedProfile?.deviceId) && !els.loginNewDevice.checked;
  if (useStoredDevice && migrationSource) {
    const approved = window.confirm(
      `Найдено локальное устройство ${migrationSource.deviceId} для endpoint ${migrationSource.server}.\n\n` +
      `Использовать его для ${state.apiUrl}? Подтверждайте только если оба endpoint принадлежат одному backend. ` +
      'После подтверждения локальные ключи и доверенные отпечатки будут перенесены на новый endpoint.'
    );
    if (!approved) throw new Error('Вход отменён. Если нужен вход без переноса старого устройства, отметьте «Войти как новое устройство».');
  }
  const device = useStoredDevice ? { device_id: storedProfile.deviceId } : { name: detectDeviceName() };
  let data;
  try {
    data = await api('/login', {
      method: 'POST',
      auth: false,
      body: { username, password, device }
    });
  } catch (error) {
    if (error instanceof ApiError && error.code === 'INVALID_CREDENTIALS') {
      error.message = useStoredDevice
        ? 'Неверное имя пользователя/пароль либо сохранённое устройство недоступно. Если сервер был сброшен или устройство удалено, отметьте «Войти как новое устройство».'
        : 'Неверное имя пользователя или пароль';
    } else if (error instanceof ApiError && error.code === 'TOKEN_INVALID' && useStoredDevice) {
      error.message = 'Сохранённое устройство отозвано. Отметьте «Войти как новое устройство».';
    }
    throw error;
  }

  const responseUserId = canonicalUuid(data.user?.id, 'user_id');
  const responseDeviceId = canonicalUuid(data.device_id, 'device_id');
  try {
    assertAccessTokenIdentity(data.access_token, responseUserId, responseDeviceId);
  } catch (error) {
    await fetch(`${state.apiUrl}/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${data.access_token}` },
      credentials: 'include'
    }).catch(() => null);
    throw error;
  }
  if (useStoredDevice && storedProfile?.userId && storedProfile.userId !== responseUserId) {
    await fetch(`${state.apiUrl}/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${data.access_token}` },
      credentials: 'include'
    }).catch(() => null);
    throw new Error('Сохранённая привязка устройства принадлежит другому user_id. Отметьте «Войти как новое устройство».');
  }
  await deleteMeta(refreshMarkerKey());
  state.user = { ...data.user, id: responseUserId };
  rememberUsers([state.user]);
  state.deviceId = responseDeviceId;
  state.deviceName = useStoredDevice && storedProfile?.deviceId === state.deviceId
    ? storedProfile.name || detectDeviceName()
    : detectDeviceName();
  setAccessToken(data);
  const profile = {
    server: state.apiUrl,
    usernameNormalized,
    userId: state.user.id,
    deviceId: state.deviceId,
    name: state.deviceName,
    updatedAt: Date.now()
  };
  await setMeta(profileKey, profile);
  await setMeta('sessionProfile', { ...profile, user: state.user, deviceName: state.deviceName });
  els.loginPassword.value = '';
  els.loginNewDevice.checked = false;
  try {
    if (useStoredDevice && migrationSource) {
      await migrateServerScopedState(migrationSource.server, state.apiUrl, responseUserId, responseDeviceId);
    }
    await ensureDeviceKey();
    await bootstrapAuthenticated();
  } catch (error) {
    clearSessionMemory();
    await deleteMeta('sessionProfile');
    renderAuthVisibility();
    throw error;
  }
}

function deviceProfileKey(usernameNormalized) {
  return `deviceProfile:${state.apiUrl}:${usernameNormalized}`;
}

async function restoreSession() {
  await migrateLegacyKeys();
  const profile = await getMeta('sessionProfile');
  if (!profile?.user || !profile.deviceId || profile.server !== state.apiUrl) {
    renderAuthVisibility();
    return;
  }
  try {
    state.user = profile.user;
    rememberUsers([state.user]);
    state.deviceId = canonicalUuid(profile.deviceId, 'device_id');
    state.deviceName = profile.deviceName || profile.name || detectDeviceName();
    await refreshAccessToken();
    if (state.deviceId !== canonicalUuid(profile.deviceId, 'device_id')) {
      throw new Error('Refresh вернул другое устройство');
    }
  } catch (error) {
    clearSessionMemory();
    await deleteMeta('sessionProfile');
    renderAuthVisibility();
    setNotice(refreshFailureMessage(error), true);
    return;
  }
  try {
    await ensureDeviceKey();
    await bootstrapAuthenticated();
  } catch (error) {
    clearSessionMemory();
    renderAuthVisibility();
    setNotice(error.message || 'Не удалось загрузить сессию', true);
  }
}

async function ensureDeviceKey() {
  await migrateLegacyKeys();
  if (!state.user?.id || !state.deviceId) throw new Error('Нет активного пользователя или устройства для ключа');
  const deviceId = canonicalUuid(state.deviceId, 'device_id');
  state.deviceId = deviceId;
  const devicesData = await api('/devices');
  const devices = itemsOf(devicesData, 'items', 'devices');
  const serverDevice = devices.find(device => (device.device_id || device.id) === deviceId);
  if (!serverDevice) throw new Error('Текущее устройство отсутствует на сервере');
  const entries = await keyEntriesForDevice(deviceId);
  const publishedPubkey = serverDevice.pubkey || '';
  const publishedFingerprint = String(serverDevice.fingerprint || '').toLowerCase();
  if (publishedPubkey) {
    const recalculated = await sha256HexBytes(base64ToBytes(publishedPubkey));
    if (publishedFingerprint && publishedFingerprint !== recalculated) {
      throw new Error('Сервер вернул fingerprint, не соответствующий SPKI устройства');
    }
    const matching = entries.find(entry => entry.fingerprint === recalculated && entry.spki === publishedPubkey);
    if (!matching) {
      throw new Error('Для опубликованного ключа этого устройства нет локального закрытого ключа. Восстановите backup или войдите как новое устройство; автоматическая замена ключа отключена.');
    }
    state.deviceKey = await hydrateDeviceKeyEntry(matching);
    return;
  }

  let rawEntry = entries.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))[0];
  if (!rawEntry) {
    rawEntry = await createDeviceKeyEntry(deviceId);
    rawEntry.userId = state.user.id;
    rawEntry.server = state.apiUrl;
    await dbPut('keyVersions', rawEntry);
  }
  state.deviceKey = await hydrateDeviceKeyEntry(rawEntry);
  const response = await api('/devices', {
    method: 'POST',
    body: { pubkey: state.deviceKey.spki }
  });
  if (canonicalUuid(response.device_id, 'device_id') !== deviceId) {
    throw new Error('Сервер подтвердил публикацию ключа для другого устройства');
  }
  if (!response.fingerprint || response.fingerprint !== state.deviceKey.fingerprint) {
    throw new Error('Отпечаток ключа устройства не совпал с серверным');
  }
}

async function keyEntriesForDevice(deviceId, userId = state.user?.id, server = state.apiUrl) {
  const normalizedDeviceId = canonicalUuid(deviceId, 'device_id');
  const entries = await dbGetAll('keyVersions');
  return entries.filter(entry =>
    entry.deviceId === normalizedDeviceId &&
    entry.userId === userId &&
    entry.server === server &&
    entry.spki &&
    entry.pkcs8 &&
    /^[0-9a-f]{64}$/.test(entry.fingerprint || '')
  );
}

async function saveRestoredKeyEntries(entries, sourceDeviceId) {
  let saved = 0;
  for (const entry of entries) {
    const scoped = {
      ...entry,
      server: state.apiUrl,
      userId: state.user?.id,
      restoredFrom: canonicalUuid(sourceDeviceId, 'source_device_id'),
      updatedAt: Date.now()
    };
    if (!await dbGet('keyVersions', scoped.id)) {
      await dbPut('keyVersions', scoped);
      saved += 1;
    }
  }
  return saved;
}

async function bootstrapAuthenticated() {
  renderAuthVisibility();
  renderProfile();
  setNotice('Загрузка данных…');
  await Promise.all([loadUsers(true), loadChats(), loadDevices(false)]);
  void detectAdminCapabilities();
  void refreshPushState();
  if (state.sideView === 'settings') void refreshBackupList(false);
  await restorePendingMessages();
  connectWs();
  await syncMissingEvents();
  setNotice('');
}

function clearSessionMemory() {
  disconnectWs(true);
  clearTimeout(state.refreshTimer);
  state.accessToken = null;
  state.tokenExpiresAt = 0;
  state.user = null;
  state.deviceId = null;
  state.deviceKey = null;
  state.users = [];
  state.usersCursor = null;
  state.userDirectory = new Map();
  state.userLookupQueue = [];
  state.userLookupProcessing = false;
  state.unresolvedUserIds = new Set();
  state.chats = [];
  state.activeChatId = null;
  state.activePeerId = null;
  state.activeMembers = [];
  state.messages = {};
  state.cursors = {};
  state.hasMore = {};
  state.plaintext = {};
  state.fileMeta = {};
  state.fileKeys = {};
  state.replyTo = {};
  state.replyTarget = null;
  state.pending.clear();
  state.online = new Set();
  state.lastSeq = 0;
  state.keyWarnings = {};
  state.devices = [];
  state.backupChoices.clear();
  state.backupListLoaded = false;
  state.backupListLoading = false;
  if (els.backupList) els.backupList.replaceChildren();
  if (els.backupListStatus) els.backupListStatus.textContent = 'Список backup не загружен';
  if (els.backupPassword) els.backupPassword.value = '';
  if (els.currentPassword) els.currentPassword.value = '';
  if (els.newPassword) els.newPassword.value = '';
  if (els.messageInput) els.messageInput.value = '';
  if (els.chatSearch) els.chatSearch.value = '';
  if (els.userSearch) els.userSearch.value = '';
  if (els.messageSearch) els.messageSearch.value = '';
  state.searchMatches = [];
  state.searchIndex = -1;
  state.capabilities = { admin: false, auditor: false };
}

async function logout() {
  const userId = state.user?.id;
  const usernameNormalized = (state.user?.username || '').trim().toLowerCase();
  const currentDeviceId = state.deviceId;
  const knownDeviceIds = new Set(state.devices.map(device => device.device_id || device.id).filter(Boolean));
  try {
    if (state.accessToken) await api('/logout', { method: 'POST', retry: false });
  } catch {
    // Серверную сессию нельзя отозвать при отсутствии связи; локальный выход всё равно выполняется.
  }
  const deleteKeys = els.deleteKeysOnLogout.checked;
  clearSessionMemory();
  await deleteMeta('sessionProfile');
  await deleteMeta(refreshMarkerKey());
  if (deleteKeys) {
    for (const entry of await dbGetAll('keyVersions')) {
      if (entry.deviceId === currentDeviceId || entry.userId === userId || knownDeviceIds.has(entry.deviceId)) {
        await dbDelete('keyVersions', entry.id);
      }
    }
    await deleteMeta('device');
    if (usernameNormalized) await deleteMeta(deviceProfileKey(usernameNormalized));
  }
  renderAuthVisibility();
  setNotice('Сессия завершена');
}

function renderAuthVisibility() {
  els.bootView.hidden = true;
  const authenticated = Boolean(state.accessToken && state.user);
  els.authView.hidden = authenticated;
  els.appView.hidden = !authenticated;
  if (!authenticated) {
    els.appView.classList.remove('chat-open');
    els.chatPane.classList.add('no-chat');
    els.welcomeScreen.hidden = false;
    els.detailsPane.hidden = true;
    setSideView('chats');
  }
}

function renderProfile() {
  if (!state.user) return;
  els.currentUsername.textContent = state.user.username || state.user.id;
  els.currentDevice.textContent = `${state.deviceName || 'Устройство'} · ${String(state.deviceId).slice(0, 8)}`;
  els.userAvatar.textContent = (state.user.username || 'A').slice(0, 1).toUpperCase();
  els.userAvatar.style.background = avatarColor(state.user.username || state.user.id);
}

function setSideView(view) {
  state.sideView = view;
  document.querySelectorAll('.side-tab').forEach(button => {
    const active = button.dataset.side === view;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  });
  for (const panel of ['chats', 'users', 'devices', 'settings', 'admin']) {
    els[`${panel}Panel`].hidden = panel !== view;
  }
  if (view === 'devices') void loadDevices(false);
  if (view === 'settings') void refreshBackupList(false);
  if (view === 'admin') void loadAdminUsers(false);
}

async function searchUsers() {
  state.usersQuery = els.userSearch.value.trim();
  await loadUsers(true).catch(showError);
}

async function loadUsers(reset = true) {
  if (!state.accessToken) return;
  if (reset) {
    state.users = [];
    state.usersCursor = null;
  }
  const query = new URLSearchParams({ limit: '50' });
  if (state.usersQuery) query.set('q', state.usersQuery);
  if (!reset && state.usersCursor) query.set('cursor', state.usersCursor);
  const data = await api(`/users?${query}`);
  const rawItems = itemsOf(data, 'items', 'users');
  rememberUsers(rawItems);
  const ownUserId = normalizeUserId(state.user?.id);
  const items = rawItems.map(normalizeUser).filter(user => user.id !== ownUserId);
  state.users = reset ? items : [...state.users, ...items.filter(item => !state.users.some(existing => existing.id === item.id))];
  state.usersCursor = data.next_cursor || null;
  els.moreUsersButton.hidden = !state.usersCursor;
  renderUsers();
}

function renderUsers() {
  els.userList.replaceChildren();
  if (!state.users.length) {
    els.userList.append(node('div', 'empty-state', 'Пользователи не найдены'));
    return;
  }
  for (const user of state.users) {
    const online = state.online.size ? state.online.has(user.id) : Boolean(user.online);
    const card = node('button', 'item-card with-avatar');
    card.type = 'button';
    const content = node('span', 'item-card-content');
    const title = node('span', 'item-title');
    title.append(node('span', '', user.username));
    const subtitle = node('span', 'item-subtitle', `${online ? 'online' : 'offline'} · ${String(user.id).slice(0, 8)}`);
    content.append(title, subtitle);
    card.append(makeItemAvatar(user.username, online), content);
    card.addEventListener('click', () => void openDirectChat(user));
    els.userList.append(card);
  }
}

function normalizeChat(raw) {
  const members = itemsOf(raw?.members, 'items').map(normalizeMember).filter(member => member.user_id);
  const id = raw.chat_id || raw.id;
  return {
    id: id ? canonicalChatId(id) : null,
    type: raw.type || (raw.title || raw.name ? 'group' : 'direct'),
    title: raw.title || raw.name || '',
    unread_count: Number(raw.unread_count || 0),
    notifications_muted: Boolean(raw.notifications_muted || raw.muted),
    members,
    peer_id: raw.peer_id || raw.peer || members.find(member => member.user_id !== state.user?.id)?.user_id || null,
    serverExists: raw?.serverExists !== false,
    raw
  };
}

function normalizeMember(raw) {
  const userId = raw.user_id || raw.id || raw.user?.id;
  return {
    user_id: userId ? canonicalUuid(userId, 'user_id') : null,
    username: raw.username || raw.user?.username || '',
    role: raw.role || 'member',
    active: raw.active !== false && !raw.left_at
  };
}

function upsertChat(chat) {
  if (!chat?.id) return;
  const index = state.chats.findIndex(item => item.id === chat.id);
  if (index >= 0) state.chats[index] = { ...state.chats[index], ...chat };
  else state.chats.unshift(chat);
}

async function loadChats() {
  const data = await api('/chats');
  const previous = new Map(state.chats.map(chat => [chat.id, chat]));
  state.chats = itemsOf(data, 'items', 'chats').map(raw => {
    const chat = normalizeChat(raw);
    rememberUsers(chat.members);
    const old = previous.get(chat.id);
    if (old) {
      if (!chat.peer_id) chat.peer_id = old.peer_id;
      if (!chat.members.length && old.members?.length) chat.members = old.members;
      if (!chat.title && old.title) chat.title = old.title;
    }
    return chat;
  }).filter(chat => chat.id);
  for (const old of previous.values()) {
    if (old.serverExists === false && !state.chats.some(chat => chat.id === old.id)) state.chats.push(old);
  }
  renderChats();
  updateDocumentTitle();
  scheduleDirectChatPeerResolution();
}

function unresolvedDirectPeerChats() {
  return state.chats.filter(chat => chat.type === 'direct' && !chat.peer_id);
}

async function matchDirectChatsWithUsers(users) {
  const unresolved = unresolvedDirectPeerChats();
  if (!unresolved.length || !state.user?.id) return false;
  let changed = false;
  const ownUserId = normalizeUserId(state.user.id);
  for (const raw of users || []) {
    const user = normalizeUser(raw);
    if (!user.id || user.id === ownUserId) continue;
    let chatId = null;
    try {
      chatId = await directChatId(state.user.id, user.id);
    } catch {
      continue;
    }
    const chat = unresolved.find(item => !item.peer_id && item.id === chatId);
    if (!chat) continue;
    chat.peer_id = user.id;
    rememberUsers([user]);
    changed = true;
  }
  return changed;
}

async function performDirectChatPeerResolution() {
  let changed = await matchDirectChatsWithUsers(state.users);
  let cursor = null;
  for (let page = 0; page < 20 && unresolvedDirectPeerChats().length && state.accessToken; page += 1) {
    const query = new URLSearchParams({ limit: '50' });
    if (cursor) query.set('cursor', cursor);
    const data = await api(`/users?${query}`);
    const rawUsers = itemsOf(data, 'items', 'users');
    rememberUsers(rawUsers);
    const ownUserId = normalizeUserId(state.user?.id);
    const users = rawUsers.map(normalizeUser).filter(user => user.id !== ownUserId);
    for (const user of users) {
      if (!state.users.some(existing => existing.id === user.id)) state.users.push(user);
    }
    changed = await matchDirectChatsWithUsers(users) || changed;
    if (changed) renderChats();
    cursor = data.next_cursor || null;
    if (!cursor) break;
  }
  const peerIds = state.chats
    .filter(chat => chat.type === 'direct' && chat.peer_id)
    .map(chat => chat.peer_id);
  if (peerIds.length) {
    try {
      changed = await resolveUsernames(peerIds) || changed;
    } catch (error) {
      console.warn('Не удалось загрузить username собеседников', error.message);
    }
  }
  return changed;
}

async function resolveDirectChatPeers() {
  if (state.directPeerResolutionPromise) return state.directPeerResolutionPromise;
  state.directPeerResolutionPromise = performDirectChatPeerResolution().finally(() => {
    state.directPeerResolutionPromise = null;
  });
  return state.directPeerResolutionPromise;
}

function scheduleDirectChatPeerResolution() {
  const missingPeerKey = unresolvedDirectPeerChats().map(chat => chat.id).sort().join('|');
  const missingNameKey = state.chats
    .filter(chat => chat.type === 'direct' && chat.peer_id && !knownUsernameById(chat.peer_id))
    .map(chat => chat.peer_id)
    .sort()
    .join('|');
  if (!missingPeerKey && !missingNameKey) return;
  const signature = `${missingPeerKey}#${missingNameKey}`;
  if (state.directPeerResolutionSignature === signature) return;
  state.directPeerResolutionSignature = signature;
  void resolveDirectChatPeers().then(changed => {
    if (!changed) return;
    renderChats();
    renderUsers();
    if (activeChat()?.type === 'direct') renderChatHeader();
  }).catch(error => {
    state.directPeerResolutionSignature = '';
    console.warn('Не удалось определить собеседников direct-чатов', error.message);
  });
}

function renderChats() {
  els.chatList.replaceChildren();
  const query = (els.chatSearch?.value || '').trim().toLowerCase();
  const visibleChats = query
    ? state.chats.filter(chat => chatDisplayName(chat).toLowerCase().includes(query))
    : state.chats;
  if (!state.chats.length) {
    els.chatList.append(node('div', 'empty-state', 'Чатов пока нет. Выберите пользователя во вкладке «Люди».'));
    return;
  }
  if (!visibleChats.length) {
    els.chatList.append(node('div', 'empty-state', 'Чаты не найдены'));
    return;
  }
  for (const chat of visibleChats) {
    const name = chatDisplayName(chat);
    const card = node('button', `item-card with-avatar${chat.id === state.activeChatId ? ' active' : ''}`);
    card.type = 'button';
    const content = node('span', 'item-card-content');
    const title = node('span', 'item-title');
    title.append(node('span', '', name));
    if (chat.unread_count > 0) {
      const badge = node('span', 'badge', String(chat.unread_count));
      title.append(badge);
    }
    const subtitle = node('span', 'item-subtitle', `${chat.type === 'group' ? 'Группа' : 'Личный чат'}${chat.notifications_muted ? ' · без звука' : ''}`);
    content.append(title, subtitle);
    const online = chat.type === 'direct' && chat.peer_id ? state.online.has(chat.peer_id) : null;
    card.append(makeItemAvatar(name, online), content);
    card.addEventListener('click', () => void selectChat(chat.id));
    els.chatList.append(card);
  }
}

function chatDisplayName(chat) {
  if (!chat) return 'Выберите чат';
  if (chat.type === 'group') return chat.title || 'Группа';
  const peer = state.users.find(user => user.id === chat.peer_id);
  const memberName = chat.members?.find(member => member.user_id === chat.peer_id)?.username;
  const usableTitle = chat.title && !looksLikeUuid(chat.title) ? chat.title : '';
  return peer?.username || memberName || knownUsernameById(chat.peer_id) || usableTitle || 'Личный чат';
}

function activeChat() {
  return state.chats.find(chat => chat.id === state.activeChatId) || null;
}

async function loadChatDetail(chatId) {
  const normalizedChatId = canonicalChatId(chatId);
  const raw = await api(`/chats/${encodeURIComponent(normalizedChatId)}`);
  const detail = normalizeChat({ ...raw, serverExists: true });
  const existing = state.chats.find(chat => chat.id === normalizedChatId);
  if (!detail.title && existing?.title) detail.title = existing.title;
  if (detail.type === 'direct') {
    detail.peer_id = detail.members.find(member => member.user_id !== state.user?.id)?.user_id || existing?.peer_id || null;
    if (detail.peer_id && await directChatId(state.user.id, detail.peer_id) !== detail.id) {
      throw new Error('Сервер вернул direct chat id, не соответствующий участникам чата');
    }
  }
  upsertChat({ ...(existing || {}), ...detail, serverExists: true });
  if (state.activeChatId === normalizedChatId) {
    state.activeMembers = detail.members;
    if (detail.type === 'direct') state.activePeerId = detail.peer_id;
  }
  return detail;
}

async function refreshChatDetail(chat) {
  try {
    return await loadChatDetail(chat.id);
  } catch (error) {
    if (chat.type === 'direct' && error instanceof ApiError && error.status === 404) {
      chat.serverExists = false;
      upsertChat(chat);
      return chat;
    }
    throw error;
  }
}

async function openDirectChat(user) {
  const chatId = await directChatId(state.user.id, user.id);
  const existing = state.chats.find(item => item.id === chatId);
  upsertChat({
    id: chatId,
    type: 'direct',
    title: user.username,
    peer_id: user.id,
    unread_count: existing?.unread_count || 0,
    notifications_muted: Boolean(existing?.notifications_muted),
    members: existing?.members || [],
    serverExists: existing?.serverExists === true
  });
  state.activePeerId = user.id;
  renderChats();
  await selectChat(chatId);
}

async function resolveDirectPeer(chat) {
  if (chat.peer_id) return chat.peer_id;
  const memberPeer = chat.members?.find(member => member.user_id !== state.user.id)?.user_id;
  if (memberPeer) {
    chat.peer_id = memberPeer;
    return memberPeer;
  }
  const directInMemory = await findDirectPeerInUsers(chat, state.users);
  if (directInMemory) return directInMemory;
  await resolveDirectChatPeers().catch(error => {
    console.warn('Не удалось определить собеседника direct-чата', error.message);
    return false;
  });
  return chat.peer_id || null;
}

async function findDirectPeerInUsers(chat, users) {
  for (const user of users) {
    if (await directChatId(state.user.id, user.id) === chat.id) {
      chat.peer_id = user.id;
      return user.id;
    }
  }
  return null;
}

async function selectChat(chatId) {
  const previousChatId = state.activeChatId;
  state.activeChatId = chatId;
  if (previousChatId !== chatId) {
    els.detailsPane.hidden = true;
    cancelReply();
    closeMessageMenu();
  }
  els.appView.classList.add('chat-open');
  renderChats();
  renderChatHeader();
  renderMessages();
  const chat = activeChat();
  if (!chat) return;
  try {
    if (chat.type === 'group') await loadGroupDetail(chat.id);
    else {
      const detail = await refreshChatDetail(chat);
      state.activePeerId = detail.peer_id || await resolveDirectPeer(detail);
    }
    renderChats();
    await loadHistory(chat, true);
    renderChatHeader();
    renderMessages(true);
    markActiveChatRead();
  } catch (error) {
    showError(error);
  }
}

function closeChatView() {
  state.activeChatId = null;
  cancelReply();
  closeMessageMenu();
  els.detailsPane.hidden = true;
  els.appView.classList.remove('chat-open');
  renderChats();
  renderChatHeader();
  renderMessages();
}

function toggleMessageSearch() {
  if (!activeChat()) return;
  els.messageSearchBar.hidden = !els.messageSearchBar.hidden;
  if (!els.messageSearchBar.hidden) {
    els.messageSearch.focus();
    return;
  }
  if (els.messageSearch.value) {
    els.messageSearch.value = '';
    void searchLocalMessages();
  }
}

async function loadGroupDetail(chatId) {
  const normalizedChatId = canonicalChatId(chatId);
  const data = await api(`/groups/${encodeURIComponent(normalizedChatId)}`);
  const rawGroup = data.group || data.chat || data;
  const members = itemsOf(rawGroup.members, 'members', 'items').map(normalizeMember).filter(member => member.user_id && member.active);
  try {
    await resolveUsernames(members.map(member => member.user_id));
  } catch (error) {
    console.warn('Не удалось загрузить username участников группы', error.message);
  }
  for (const member of members) {
    if (!member.username) member.username = knownUsernameById(member.user_id);
  }
  const existing = state.chats.find(item => item.id === normalizedChatId);
  const detail = normalizeChat({
    ...rawGroup,
    id: rawGroup.id || rawGroup.chat_id || normalizedChatId,
    type: 'group',
    serverExists: true
  });
  detail.title = rawGroup.title || rawGroup.name || detail.title;
  detail.members = members;
  if (existing) {
    if (rawGroup.unread_count === undefined) detail.unread_count = existing.unread_count;
    if (rawGroup.notifications_muted === undefined && rawGroup.muted === undefined) detail.notifications_muted = existing.notifications_muted;
  }
  upsertChat({ ...(existing || {}), ...detail, serverExists: true });
  if (state.activeChatId === normalizedChatId) state.activeMembers = members;
  return members;
}

async function loadHistory(chat, initial = false) {
  const params = new URLSearchParams({ limit: '50' });
  const directPeerId = chat.type === 'direct'
    ? chat.peer_id || (chat.id === state.activeChatId ? state.activePeerId : null)
    : null;
  if (directPeerId) params.set('to', directPeerId);
  else params.set('chat_id', chat.id);
  if (!initial && state.cursors[chat.id]) params.set('before', state.cursors[chat.id]);
  let data;
  try {
    data = await api(`/history?${params}`);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) data = { items: [], next_cursor: null };
    else throw error;
  }
  const messages = itemsOf(data, 'items', 'messages').map(item => {
    const normalized = normalizeMessage(item);
    if (!normalized.chat_id) normalized.chat_id = chat.id;
    return normalized;
  });
  mergeMessages(chat.id, messages);
  state.cursors[chat.id] = data.next_cursor || null;
  state.hasMore[chat.id] = Boolean(data.next_cursor);
  await decryptMessages(messages);
}

function normalizeMessage(raw) {
  return {
    ...raw,
    id: raw.id || raw.message_id,
    chat_id: raw.chat_id,
    sender_id: normalizeUserId(raw.sender_id || raw.sender),
    sender_device_id: raw.sender_device_id || raw.sender_device,
    created_at: raw.created_at || Date.now(),
    available: raw.available !== false,
    status: raw.status || 'sent'
  };
}

const MESSAGE_MERGE_COMPARE_FIELDS = [
  'id', 'chat_id', 'sender_id', 'sender_device_id', 'client_msg_id', 'type', 'created_at',
  'available', 'status', 'pending', 'failed', 'localOwn', 'localPlaintext', 'seq'
];

function sameMessageForRender(first, second) {
  return MESSAGE_MERGE_COMPARE_FIELDS.every(field => (first[field] ?? null) === (second[field] ?? null));
}

function mergeMessages(chatId, messages) {
  const list = state.messages[chatId] || (state.messages[chatId] = []);
  const result = { added: 0, changed: 0 };
  for (const message of messages) {
    if (!message.id) continue;
    const index = list.findIndex(item => item.id === message.id ||
      (message.client_msg_id && item.client_msg_id === message.client_msg_id && item.sender_device_id === message.sender_device_id));
    if (index >= 0) {
      const merged = { ...list[index], ...message, pending: false };
      if (!sameMessageForRender(list[index], merged)) result.changed += 1;
      list[index] = merged;
    } else {
      list.push(message);
      result.added += 1;
    }
  }
  list.sort((a, b) => (a.created_at - b.created_at) || ((a.seq || 0) - (b.seq || 0)));
  return result;
}

function renderChatHeader() {
  const chat = activeChat();
  els.chatPane.classList.toggle('no-chat', !chat);
  els.welcomeScreen.hidden = Boolean(chat);
  if (!chat) {
    els.chatTitle.textContent = 'Выберите чат';
    els.chatMeta.textContent = '';
    els.chatFingerprint.textContent = '';
    els.chatAvatar.textContent = '';
    els.chatAvatar.style.background = '';
    els.chatFingerprint.disabled = true;
    els.searchMessagesButton.disabled = true;
    els.muteChatButton.disabled = true;
    els.groupInfoButton.disabled = true;
    els.messageSearchBar.hidden = true;
    return;
  }
  const name = chatDisplayName(chat);
  els.chatAvatar.textContent = name.trim().slice(0, 1).toUpperCase() || 'A';
  els.chatAvatar.style.background = avatarColor(name);
  els.chatFingerprint.disabled = chat.type !== 'direct';
  els.searchMessagesButton.disabled = false;
  els.chatTitle.textContent = name;
  const members = chat.type === 'group' ? ` · участников: ${(chat.members || []).length || '—'}` : '';
  const peerId = state.activePeerId || chat.peer_id;
  const presence = chat.type === 'direct' && peerId ? ` · ${state.online.has(peerId) ? 'online' : 'offline'}` : '';
  els.chatMeta.textContent = `${chat.type === 'group' ? 'Групповой чат' : 'Личный чат'}${members}${presence} · id ${String(chat.id).slice(0, 12)}`;
  els.muteChatButton.disabled = false;
  const muteLabel = chat.notifications_muted ? 'Включить звук' : 'Без звука';
  els.muteChatButton.querySelector('.action-label').textContent = muteLabel;
  els.muteChatButton.setAttribute('aria-label', muteLabel);
  els.muteChatButton.title = muteLabel;
  els.muteChatButton.classList.toggle('muted-state', chat.notifications_muted);
  els.groupInfoButton.disabled = chat.type !== 'group';
  renderFingerprint(chat);
  renderKeyWarning();
}

function compactFingerprint(formatted) {
  const text = String(formatted || '');
  if (text.length <= 39) return text;
  return `${text.slice(0, 24)}…${text.slice(-9)}`;
}

async function renderFingerprint(chat) {
  els.chatFingerprint.textContent = '';
  els.chatFingerprint.title = '';
  if (chat.type !== 'direct') return;
  const peerId = state.activePeerId || chat.peer_id;
  if (!peerId) return;
  try {
    const keys = await fetchUserKeys(peerId);
    const warnings = keys
      .filter(device => device.changed || device.pendingApproval)
      .map(device => ({
        userId: peerId,
        deviceId: device.device_id,
        fingerprint: device.fingerprint,
        kind: device.changed ? 'changed' : 'new-device'
      }));
    if (warnings.length) state.keyWarnings[chat.id] = warnings;
    else delete state.keyWarnings[chat.id];
    renderKeyWarning();
    const formatted = keys.map(key => formatFingerprint(key.fingerprint));
    els.chatFingerprint.title = formatted.join('\n');
    els.chatFingerprint.textContent = keys.length
      ? `Отпечаток: ${compactFingerprint(formatted[0])}${keys.length > 1 ? ` · ещё ${keys.length - 1}` : ''}`
      : 'У собеседника пока нет активных ключей';
  } catch {
    els.chatFingerprint.textContent = 'Не удалось загрузить отпечаток ключа';
  }
}

async function openEncryptionDetails() {
  const chat = activeChat();
  const peerId = chat?.type === 'direct' ? state.activePeerId || chat.peer_id : null;
  if (!peerId) return;
  try {
    const keys = await fetchUserKeys(peerId, true);
    els.detailsPane.replaceChildren();
    const header = node('div', 'details-header');
    header.append(node('h2', '', 'Ключи шифрования'));
    header.append(makeButton('Закрыть', () => { els.detailsPane.hidden = true; }));
    els.detailsPane.append(header);
    els.detailsPane.append(node('p', 'muted', `Сверьте отпечатки устройств пользователя ${chatDisplayName(chat)} по независимому каналу. Полный отпечаток можно сравнить посимвольно ниже.`));
    if (!keys.length) {
      els.detailsPane.append(node('div', 'empty-state', 'У собеседника пока нет активных ключей'));
    }
    for (const device of keys) {
      const row = node('div', 'device-row');
      row.append(
        node('strong', '', device.name || `Устройство ${String(device.device_id).slice(0, 8)}`),
        node('div', 'muted', `ID: ${device.device_id}${device.revoked_at ? ' · отозвано' : ' · активно'}`),
        node('div', 'fingerprint', formatFingerprint(device.fingerprint))
      );
      els.detailsPane.append(row);
    }
    els.detailsPane.hidden = false;
  } catch (error) {
    showError(error);
  }
}

function messageRenderKey(message) {
  return `message:${message.client_msg_id || message.id}`;
}

function renderKeyedChildren(box, entries) {
  const existing = new Map();
  for (const child of [...box.children]) {
    if (child.dataset.renderKey) existing.set(child.dataset.renderKey, child);
  }
  const wanted = new Set();
  let current = box.firstChild;
  for (const entry of entries) {
    wanted.add(entry.key);
    let child = existing.get(entry.key) || null;
    if (child) {
      existing.delete(entry.key);
      if (entry.update) entry.update(child);
    } else {
      child = entry.create();
      child.dataset.renderKey = entry.key;
    }
    if (child === current) current = current.nextSibling;
    else box.insertBefore(child, current);
  }
  for (const child of [...box.children]) {
    if (!wanted.has(child.dataset.renderKey)) child.remove();
  }
}

function renderMessages(scrollToEnd = false) {
  const chat = activeChat();
  const box = els.messages;
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 100;
  els.sendButton.disabled = !chat;
  const entries = [];
  if (!chat) {
    entries.push({
      key: 'empty:no-chat',
      create: () => node('div', 'empty-state', 'Выберите чат или пользователя')
    });
  } else {
    if (state.hasMore[chat.id]) {
      entries.push({
        key: 'load-more',
        create: () => makeButton('Загрузить более старые сообщения', () => void loadOlderMessages(), 'load-more')
      });
    }
    const list = state.messages[chat.id] || [];
    if (!list.length) {
      entries.push({
        key: 'empty:no-messages',
        create: () => node('div', 'empty-state', 'Сообщений пока нет')
      });
    }
    for (const message of list) {
      entries.push({
        key: messageRenderKey(message),
        create: () => renderMessage(message),
        update: item => renderMessage(message, item)
      });
    }
  }
  renderKeyedChildren(box, entries);
  if (scrollToEnd || nearBottom) box.scrollTop = box.scrollHeight;
  updateComposer();
}

function formatMessageTime(value) {
  const date = new Date(value || Date.now());
  if (Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const time = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  if (date.toDateString() === now.toDateString()) return time;
  return `${date.toLocaleDateString([], { day: '2-digit', month: '2-digit' })} ${time}`;
}

function deliveryStatusIcon(status) {
  if (status === 'read') return '✓✓';
  if (status === 'delivered') return '✓✓';
  if (status === 'failed') return '!';
  if (status === 'pending') return '…';
  return '✓';
}

function renderMessage(message, item = node('article')) {
  const chat = activeChat();
  const own = message.sender_id === state.user?.id || message.localOwn;
  const author = chat?.type === 'group' && !own ? usernameById(message.sender_id) : '';
  const text = state.plaintext[message.id] || message.localPlaintext ||
    (message.available === false ? 'Сообщение недоступно на этом устройстве' : 'Расшифровка…');
  const status = message.pending ? 'pending' : message.failed ? 'failed' : (message.status || 'sent');
  const hasFile = Boolean(message.type === 'file' && state.fileMeta[message.id]);
  const replyData = state.replyTo[message.id] || message.localReplyTo || null;
  const quote = replyData ? quoteDisplayInfo(replyData, message.chat_id) : null;
  const canReply = Boolean(replyTargetForMessage(message));
  const signature = JSON.stringify([
    message.id || message.client_msg_id,
    own,
    author,
    text,
    status,
    Boolean(message.pending),
    Boolean(message.failed),
    hasFile,
    message.type || '',
    message.created_at || 0,
    message.seq || 0,
    message.available !== false,
    canReply,
    quote ? [quote.author, quote.snippet, quote.jumpable, quote.targetId] : null
  ]);
  if (item.dataset.renderSignature === signature) return item;
  item.dataset.renderSignature = signature;
  const classes = ['message'];
  if (own) classes.push('own');
  if (message.pending) classes.push('pending');
  if (message.failed) classes.push('failed');
  item.className = classes.join(' ');
  item.dataset.messageId = message.id || message.client_msg_id;
  item.replaceChildren();
  if (author) item.append(node('div', 'message-author', author));
  if (quote) {
    const quoteNode = node('button', `message-quote${quote.jumpable ? '' : ' static'}`);
    quoteNode.type = 'button';
    quoteNode.append(node('span', 'message-quote-author', quote.author));
    quoteNode.append(node('span', 'message-quote-text', quote.snippet));
    if (quote.jumpable) {
      quoteNode.title = 'Перейти к исходному сообщению';
      quoteNode.addEventListener('click', event => {
        event.stopPropagation();
        jumpToMessage(quote.targetId);
      });
    } else {
      quoteNode.disabled = true;
    }
    item.append(quoteNode);
  }
  item.append(node('div', 'message-text', text));
  if (hasFile) {
    item.append(makeButton('Скачать файл', () => void downloadFile(message), 'file-download'));
  }
  const meta = node('div', 'message-meta');
  const timeNode = node('span', 'message-time', formatMessageTime(message.created_at));
  timeNode.title = `${formatTime(message.created_at)}${message.seq ? ` · seq ${message.seq}` : ''}`;
  meta.append(timeNode);
  if (own) {
    const statusNode = node('span', `message-status status-${status}`, deliveryStatusIcon(status));
    statusNode.title = status;
    meta.append(statusNode);
  }
  item.append(meta);
  if (own && message.failed) {
    item.append(makeButton('Повторить отправку', () => void retryFailedPending(message.client_msg_id || message.id), 'retry-message'));
  }
  if (canReply) {
    const replyButton = node('button', 'message-reply-action', '↩');
    replyButton.type = 'button';
    replyButton.title = 'Ответить';
    replyButton.setAttribute('aria-label', 'Ответить на сообщение');
    replyButton.addEventListener('click', event => {
      event.stopPropagation();
      startReply(message);
    });
    item.append(replyButton);
  }
  return item;
}

function usernameById(userId) {
  const normalized = normalizeUserId(userId);
  if (normalized === normalizeUserId(state.user?.id)) return 'Вы';
  return knownUsernameById(normalized) || String(userId || '').slice(0, 8);
}

function updateRenderedMessage(message) {
  if (message.chat_id !== state.activeChatId) return false;
  const key = messageRenderKey(message);
  const item = [...els.messages.children].find(child => child.dataset.renderKey === key);
  if (!item) return false;
  renderMessage(message, item);
  return true;
}

async function decryptMessages(messages) {
  await Promise.all(messages.map(message => decryptMessage(message).catch(() => null)));
}

async function decryptMessage(message) {
  if (!message?.id || state.plaintext[message.id] || message.available === false || !message.key) return false;
  try {
    const entries = await decryptionKeyEntries();
    const decrypted = await decryptMessageWithKeys(message, entries);
    await applyDecodedMessage(message, decrypted.payload);
    return true;
  } catch (error) {
    console.warn('Не удалось расшифровать сообщение', message.id, error.message);
    state.plaintext[message.id] = DECRYPTION_FAILURE_TEXT;
    return true;
  }
}

async function decryptionKeyEntries() {
  const entries = [];
  const seen = new Set();
  if (state.deviceKey?.deviceId === state.deviceId) {
    entries.push(state.deviceKey);
    seen.add(state.deviceKey.fingerprint);
  }
  for (const rawEntry of await keyEntriesForDevice(state.deviceId)) {
    if (seen.has(rawEntry.fingerprint)) continue;
    entries.push(await hydrateDeviceKeyEntry(rawEntry));
    seen.add(rawEntry.fingerprint);
  }
  return entries;
}

async function decryptMessageWithKeys(message, entries) {
  if (!entries.length) throw new Error('Нет закрытых ключей текущего устройства');
  let rawMessageKey = null;
  for (const entry of entries) {
    try {
      rawMessageKey = await unwrapAesKeyBytes(message.key, entry.privateKey);
      break;
    } catch {
      // Для старых версий ключа того же device_id пробуем следующую локальную пару.
    }
  }
  if (!rawMessageKey) throw new Error('RSA-OAEP конверт не снят ни одним ключом текущего устройства');
  const messageKey = await importAesKeyBytes(rawMessageKey);
  const plaintextBytes = await decryptBytes(
    messageKey,
    message.data,
    message.iv,
    additionalData(message.chat_id, message.client_msg_id, message.sender_device_id)
  );
  return {
    payload: decodeMessagePayload(plaintextBytes, message.type),
    rawMessageKey,
    messageKey
  };
}

function textCacheEntry(message, text) {
  return {
    id: `${state.apiUrl}|${state.user?.id}|${state.deviceId}|${message.id}`,
    server: state.apiUrl,
    userId: state.user?.id,
    deviceId: state.deviceId,
    messageId: message.id,
    chatId: message.chat_id,
    text,
    createdAt: message.created_at
  };
}

async function applyDecodedMessage(message, payload) {
  if (payload.reply_to) state.replyTo[message.id] = payload.reply_to;
  if (payload.kind === 'file') {
    state.fileMeta[message.id] = payload;
    state.fileKeys[message.id] = await importAesKeyBytes(base64ToBytes(payload.file_key));
    state.plaintext[message.id] = `Файл: ${payload.name} (${formatBytes(payload.size)})`;
    await dbPut('texts', textCacheEntry(message, payload.name));
    return;
  }
  state.plaintext[message.id] = payload.text;
  await dbPut('texts', textCacheEntry(message, payload.text));
}

function formatBytes(bytes) {
  const value = Number(bytes || 0);
  if (value > 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)} МБ`;
  if (value > 1024) return `${(value / 1024).toFixed(1)} КБ`;
  return `${value} Б`;
}

async function maybeLoadOlder() {
  if (els.messages.scrollTop > 40) return;
  await loadOlderMessages();
}

async function loadOlderMessages() {
  const chat = activeChat();
  if (!chat || !state.hasMore[chat.id] || els.messages.dataset.loadingOlder) return;
  els.messages.dataset.loadingOlder = '1';
  try {
    const oldHeight = els.messages.scrollHeight;
    await loadHistory(chat, false);
    renderMessages();
    els.messages.scrollTop = els.messages.scrollHeight - oldHeight;
  } catch (error) {
    showError(error);
  } finally {
    delete els.messages.dataset.loadingOlder;
  }
}

function trustIdFor(userId, deviceId) {
  if (!state.user?.id || !state.deviceId) throw new Error('Нет активного владельца доверенных ключей');
  return `${state.apiUrl}|${state.user.id}|${state.deviceId}|${canonicalUuid(userId, 'user_id')}|${canonicalUuid(deviceId, 'device_id')}`;
}

async function fetchUserKeys(userId, force = false) {
  const normalizedUserId = canonicalUuid(userId, 'user_id');
  const data = await api(`/users/${encodeURIComponent(normalizedUserId)}/keys`);
  if (!data.user_id || canonicalUuid(data.user_id, 'user_id') !== normalizedUserId) {
    throw new Error('Сервер вернул ключи другого пользователя');
  }
  const trustPrefix = `${state.apiUrl}|${state.user?.id}|${state.deviceId}|${normalizedUserId}|`;
  const existingUserTrusts = (await dbGetAll('trust')).filter(entry => String(entry.id || '').startsWith(trustPrefix));
  const hadTrustedKeysBefore = existingUserTrusts.some(entry => !entry.pendingApproval);
  const devices = itemsOf(data, 'devices', 'items').filter(device => (device.device_id || device.deviceId) && device.pubkey);
  const result = [];
  for (const device of devices) {
    const deviceId = canonicalUuid(device.device_id || device.deviceId, 'device_id');
    const spkiBytes = base64ToBytes(device.pubkey);
    const fingerprint = await sha256HexBytes(spkiBytes);
    if (device.fingerprint && String(device.fingerprint).toLowerCase() !== fingerprint) {
      throw new Error('Сервер вернул fingerprint, не соответствующий публичному ключу');
    }
    const trustId = trustIdFor(normalizedUserId, deviceId);
    const trusted = await dbGet('trust', trustId);
    const requiresApproval = !trusted && hadTrustedKeysBefore;
    if (!trusted) {
      await dbPut('trust', {
        id: trustId,
        server: state.apiUrl,
        ownerUserId: state.user.id,
        ownerDeviceId: state.deviceId,
        userId: normalizedUserId,
        deviceId,
        fingerprint,
        firstSeenAt: Date.now(),
        pendingApproval: requiresApproval,
        tofu: !requiresApproval
      });
    }
    result.push({
      ...device,
      device_id: deviceId,
      user_id: normalizedUserId,
      fingerprint,
      changed: trusted && trusted.fingerprint !== fingerprint,
      newlySeen: !trusted,
      pendingApproval: trusted ? Boolean(trusted.pendingApproval) : requiresApproval,
      publicKey: await importPublicKey(device.pubkey)
    });
  }
  return result;
}

async function trustedDevicesForUsers(userIds) {
  const allDevices = [];
  const warnings = [];
  const withoutKeys = [];
  for (const userId of [...new Set(userIds.map(id => canonicalUuid(id, 'user_id')))]) {
    const devices = await fetchUserKeys(userId, true);
    if (!devices.length) withoutKeys.push(userId);
    if (userId === state.user.id) {
      const currentPublished = devices.find(device => device.device_id === state.deviceId);
      if (currentPublished && state.deviceKey?.fingerprint && currentPublished.fingerprint !== state.deviceKey.fingerprint) {
        throw new Error('Опубликованный ключ текущего устройства не совпадает с локальным закрытым ключом. Отправка остановлена; восстановите backup или выполните вход заново.');
      }
    }
    for (const device of devices) {
      if (device.changed || device.pendingApproval) {
        warnings.push({
          userId,
          deviceId: device.device_id,
          fingerprint: device.fingerprint,
          kind: device.changed ? 'changed' : 'new-device'
        });
      } else allDevices.push(device);
    }
  }
  if (warnings.length) {
    const error = new Error('Ключ или список устройств собеседника изменился. Отправка заблокирована до подтверждения.');
    error.keyWarnings = warnings;
    throw error;
  }
  if (withoutKeys.length) {
    throw new Error('У одного или нескольких участников нет активных опубликованных ключей. Отправка остановлена, чтобы не создать нечитаемое сообщение.');
  }
  if (!allDevices.some(device => device.user_id === state.user.id && device.device_id === state.deviceId)) {
    throw new Error('Текущее устройство отсутствует среди опубликованных ключей отправителя');
  }
  return allDevices;
}

async function participantIdsForChat(chat) {
  if (chat.type === 'group') {
    const members = await loadGroupDetail(chat.id);
    return members.filter(member => member.active !== false).map(member => member.user_id);
  }
  const peerId = chat.peer_id ||
    (chat.id === state.activeChatId ? state.activePeerId : null) ||
    await resolveDirectPeer(chat);
  if (!peerId) throw new Error('Не удалось определить собеседника личного чата');
  return [state.user.id, peerId];
}

async function prepareEncryptedMessage(chat, plaintextBytes, type, mentions = [], fixedClientMsgId = null) {
  if (!['text', 'file'].includes(type)) throw new Error('Внутренний type сообщения должен быть text или file');
  const clientMsgId = canonicalUuid(fixedClientMsgId || randomId(), 'client_msg_id');
  const chatId = canonicalChatId(chat.id);
  const senderDeviceId = canonicalUuid(state.deviceId, 'device_id');
  const participantIds = await participantIdsForChat(chat);
  let directPeerId = null;
  if (chat.type === 'direct') {
    directPeerId = participantIds.find(userId => userId !== state.user?.id) || null;
    if (!directPeerId) throw new Error('Не удалось определить собеседника личного чата');
    if (await directChatId(state.user.id, directPeerId) !== chatId) {
      throw new Error('Direct chat id не соответствует формуле SHA-256 для участников. Отправка остановлена.');
    }
  }
  const devices = await trustedDevicesForUsers(participantIds);
  if (!devices.length) throw new Error('Нет активных устройств для шифрования сообщения');
  const aad = additionalData(chatId, clientMsgId, senderDeviceId);
  const encrypted = await encryptBytes(plaintextBytes, aad);
  const keys = await wrapAesKeyForDevices(encrypted.key, devices);
  const payload = {
    client_msg_id: clientMsgId,
    type,
    data: encrypted.data,
    iv: encrypted.iv,
    keys,
    mentions: mentions || []
  };
  if (chat.type === 'direct') payload.to = canonicalUuid(directPeerId, 'user_id');
  else payload.chat_id = chatId;
  return { clientMsgId, payload, key: encrypted.key };
}

async function persistPending(pending) {
  state.pending.set(pending.clientMsgId, pending);
  await dbPut('pending', pending);
}

async function queueMessage(chat, payload, plaintext, type, extra = {}) {
  const pending = {
    clientMsgId: payload.client_msg_id,
    userId: state.user?.id,
    deviceId: state.deviceId,
    chatId: chat.id,
    payload,
    plaintext,
    type,
    server: state.apiUrl,
    createdAt: Date.now(),
    status: 'pending',
    requestId: null,
    ...extra
  };
  await persistPending(pending);
  upsertLocalPending(pending);
  renderMessages(true);
  sendPendingMessage(pending);
}

function upsertLocalPending(pending) {
  mergeMessages(pending.chatId, [{
    id: pending.clientMsgId,
    chat_id: pending.chatId,
    sender_id: state.user.id,
    sender_device_id: state.deviceId,
    client_msg_id: pending.clientMsgId,
    type: pending.type,
    created_at: pending.createdAt,
    status: 'sent',
    pending: pending.status !== 'failed',
    failed: pending.status === 'failed',
    localOwn: true,
    localPlaintext: pending.plaintext,
    localReplyTo: pending.replyTo || null
  }]);
}

function updateLocalPendingMessage(pending) {
  const list = state.messages[pending.chatId] || [];
  const local = list.find(item => item.id === pending.clientMsgId || item.client_msg_id === pending.clientMsgId);
  if (!local) return;
  local.pending = pending.status !== 'failed';
  local.failed = pending.status === 'failed';
}

async function markPendingFailed(pending, failureKind) {
  pending.status = 'failed';
  pending.failureKind = failureKind;
  updateLocalPendingMessage(pending);
  await dbPut('pending', pending);
  if (pending.chatId === state.activeChatId) renderMessages();
}

async function markPendingRetrying(pending) {
  pending.status = 'pending';
  delete pending.failureKind;
  updateLocalPendingMessage(pending);
  await dbPut('pending', pending);
  if (pending.chatId === state.activeChatId) renderMessages(true);
}

async function retryFailedPending(clientMsgId) {
  const pending = state.pending.get(clientMsgId);
  if (!pending || pending.status !== 'failed') return;
  const failureKind = pending.failureKind;
  await markPendingRetrying(pending);
  if (pending.draft || !pending.payload || failureKind !== 'transport') {
    if (pending.draft || !pending.payload) sendPendingMessage(pending);
    else await retryPendingAfterKeyMismatch(pending);
    return;
  }
  sendPendingMessage(pending);
}

function sendPendingMessage(pending) {
  if (!state.wsAuthenticated || pending.status === 'failed') return;
  if (pending.requestId && pending.wsConnectionId === state.wsConnectionId) return;
  if (pending.draft || !pending.payload) {
    void materializePendingDraft(pending);
    return;
  }
  try {
    pending.requestId = sendWs('message', pending.payload);
    pending.wsConnectionId = state.wsConnectionId;
    pending.status = 'pending';
    void dbPut('pending', pending);
  } catch {
    pending.requestId = null;
    void markPendingFailed(pending, 'transport');
  }
}

async function materializePendingDraft(pending) {
  if (pending.materializing) return;
  pending.materializing = true;
  try {
    const chat = state.chats.find(item => item.id === pending.chatId);
    if (!chat) throw new Error('Чат для отложенного сообщения не найден');
    if (pending.deviceId !== state.deviceId) throw new Error('Отложенное сообщение принадлежит другому устройству');
    const prepared = await prepareEncryptedMessage(
      chat,
      encodeTextPayload(pending.plaintext, pending.replyTo || null),
      pending.type,
      mentionsFromText(pending.plaintext, chat),
      pending.clientMsgId
    );
    prepared.payload.client_msg_id = pending.clientMsgId;
    pending.payload = prepared.payload;
    pending.draft = false;
    await dbPut('pending', pending);
    sendPendingMessage(pending);
  } catch (error) {
    await markPendingFailed(pending, 'prepare');
    showError(error);
  } finally {
    pending.materializing = false;
  }
}

function isOfflineLikeError(error) {
  return error instanceof TypeError || (error instanceof ApiError && [502, 503, 504].includes(error.status));
}

async function queueDraftMessage(chat, plaintext, type = 'text', extra = {}) {
  const pending = {
    clientMsgId: randomId(),
    userId: state.user?.id,
    deviceId: state.deviceId,
    chatId: chat.id,
    draft: true,
    offlineDraft: true,
    payload: null,
    plaintext,
    type,
    server: state.apiUrl,
    createdAt: Date.now(),
    status: 'pending',
    requestId: null,
    ...extra
  };
  await persistPending(pending);
  upsertLocalPending(pending);
  renderMessages(true);
  setNotice('Нет соединения. Сообщение сохранено локально и будет отправлено автоматически.');
}

async function restorePendingMessages() {
  const records = await dbGetAll('pending');
  for (const record of records) {
    if (record.userId && record.userId !== state.user?.id) continue;
    if (record.server && record.server !== state.apiUrl) continue;
    if (!record.userId || !record.deviceId) continue;
    if (record.deviceId !== state.deviceId) continue;
    state.pending.set(record.clientMsgId, record);
    upsertLocalPending(record);
  }
}

async function sendPendingMessages() {
  for (const pending of [...state.pending.values()]) {
    if (pending.status === 'failed') continue;
    if (pending.requestId && pending.wsConnectionId !== state.wsConnectionId) {
      const alreadySaved = await reconcilePendingBeforeResend(pending);
      if (alreadySaved) continue;
    }
    sendPendingMessage(pending);
  }
}

async function reconcilePendingBeforeResend(pending) {
  const chat = state.chats.find(item => item.id === pending.chatId);
  if (!chat) return false;
  try {
    const saved = await findPendingInHistory(chat, pending);
    if (!saved) return false;
    state.pending.delete(pending.clientMsgId);
    await dbDelete('pending', pending.clientMsgId);
    mergeMessages(chat.id, [saved]);
    if (!state.plaintext[saved.id]) state.plaintext[saved.id] = pending.plaintext;
    await decryptMessage(saved);
    chat.serverExists = true;
    if (chat.id === state.activeChatId) renderMessages(true);
    return true;
  } catch (error) {
    console.warn('Не удалось проверить историю перед повтором сообщения', error.message);
    return false;
  }
}

function mentionsFromText(text, chat) {
  if (chat.type !== 'group') return [];
  const result = [];
  for (const member of chat.members || []) {
    const username = member.username || state.users.find(user => user.id === member.user_id)?.username;
    if (username && text.includes(`@${username}`)) result.push(member.user_id);
  }
  return [...new Set(result)];
}

function replyTargetForMessage(message) {
  if (!message?.id || message.pending || message.failed) return null;
  if (message.id === message.client_msg_id) return null;
  if (!message.sender_id) return null;
  try {
    return {
      message_id: canonicalUuid(message.id),
      sender_id: canonicalUuid(message.sender_id),
      kind: message.type === 'file' ? 'file' : 'text',
      chatId: canonicalChatId(message.chat_id)
    };
  } catch {
    return null;
  }
}

function originalMessageFor(target) {
  return (state.messages[target.chatId] || []).find(item => item.id === target.message_id) || null;
}

function replyPreviewFor(target) {
  const original = originalMessageFor(target);
  if (target.kind === 'file') {
    const name = original ? state.fileMeta[original.id]?.name : target.fileName;
    const cleaned = name ? String(name).split(/[\\/]/).pop().trim() : '';
    return cleaned ? [...cleaned].slice(0, 200).join('') : undefined;
  }
  const text = original ? (state.plaintext[original.id] || original.localPlaintext || '') : '';
  if (!text || text === DECRYPTION_FAILURE_TEXT) return undefined;
  return [...text].slice(0, 200).join('');
}

function buildReplyToPayload(target) {
  const payload = {
    message_id: target.message_id,
    sender_id: target.sender_id,
    kind: target.kind
  };
  const preview = replyPreviewFor(target);
  if (preview) payload.preview = preview;
  return payload;
}

function activeReplyTarget(chat) {
  if (!state.replyTarget || !state.activeChatId) return null;
  if (chat && state.replyTarget.chatId !== canonicalChatId(chat.id)) return null;
  try {
    return state.replyTarget.chatId === canonicalChatId(state.activeChatId) ? state.replyTarget : null;
  } catch {
    return null;
  }
}

function startReply(message) {
  const target = replyTargetForMessage(message);
  if (!target) return;
  const meta = state.fileMeta[message.id];
  if (target.kind === 'file' && meta?.name) target.fileName = meta.name;
  state.replyTarget = target;
  updateReplyBar();
  els.messageInput.focus();
}

function cancelReply() {
  if (!state.replyTarget) return;
  state.replyTarget = null;
  updateReplyBar();
}

function updateReplyBar() {
  const chat = activeChat();
  const target = activeReplyTarget(chat);
  els.replyBar.hidden = !target;
  if (!target) return;
  els.replyBarAuthor.textContent = `Ответ: ${usernameById(target.sender_id)}`;
  els.replyBarText.textContent = replyPreviewFor(target) || (target.kind === 'file' ? 'Файл' : 'Сообщение');
}

function quoteDisplayInfo(reply, chatId) {
  const original = (state.messages[chatId] || []).find(item => item.id === reply.message_id);
  const senderId = original?.sender_id || reply.sender_id;
  const kind = original?.type === 'file' ? 'file' : (original?.type === 'text' ? 'text' : reply.kind);
  let snippet = '';
  if (original && original.available !== false) {
    if (kind === 'file') {
      const name = state.fileMeta[original.id]?.name;
      if (name) snippet = `Файл: ${name}`;
    } else {
      const text = state.plaintext[original.id] || original.localPlaintext || '';
      if (text && text !== DECRYPTION_FAILURE_TEXT) snippet = text;
    }
  }
  if (!snippet && typeof reply.preview === 'string') snippet = reply.preview;
  if (!snippet) snippet = original ? (kind === 'file' ? 'Файл' : 'Сообщение') : 'Исходное сообщение недоступно';
  return {
    author: usernameById(senderId),
    snippet: [...snippet].slice(0, 140).join(''),
    jumpable: Boolean(original),
    targetId: reply.message_id
  };
}

function jumpToMessage(messageId) {
  const target = els.messages.querySelector(`[data-message-id="${escapeId(messageId)}"]`);
  if (!target) return;
  target.scrollIntoView({ block: 'center', behavior: 'smooth' });
  target.classList.add('highlight');
  setTimeout(() => target.classList.remove('highlight'), 1800);
}

let activeMessageMenu = null;

function closeMessageMenu() {
  if (!activeMessageMenu) return;
  activeMessageMenu.backdrop.remove();
  activeMessageMenu.menu.remove();
  activeMessageMenu = null;
}

function showMessageMenu(x, y, message) {
  closeMessageMenu();
  const backdrop = node('div', 'context-menu-backdrop');
  const menu = node('div', 'context-menu');
  menu.setAttribute('role', 'menu');
  const replyItem = makeButton('Ответить', () => {
    closeMessageMenu();
    startReply(message);
  }, 'context-menu-item');
  replyItem.setAttribute('role', 'menuitem');
  menu.append(replyItem);
  const copyText = state.plaintext[message.id] || message.localPlaintext || '';
  if (copyText && copyText !== DECRYPTION_FAILURE_TEXT && message.type !== 'file') {
    const copyItem = makeButton('Копировать текст', () => {
      closeMessageMenu();
      navigator.clipboard?.writeText(copyText).then(
        () => setNotice('Текст скопирован'),
        () => setNotice('Не удалось скопировать текст', true)
      );
    }, 'context-menu-item');
    copyItem.setAttribute('role', 'menuitem');
    menu.append(copyItem);
  }
  document.body.append(backdrop, menu);
  const rect = menu.getBoundingClientRect();
  menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - rect.width - 8))}px`;
  menu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - rect.height - 8))}px`;
  backdrop.addEventListener('pointerdown', closeMessageMenu);
  backdrop.addEventListener('contextmenu', event => {
    event.preventDefault();
    closeMessageMenu();
  });
  activeMessageMenu = { menu, backdrop };
  try { window.getSelection()?.removeAllRanges(); } catch { /* выделение не критично */ }
}

function messageFromElement(element) {
  const item = element.closest?.('.message');
  if (!item) return null;
  const id = item.dataset.messageId;
  if (!id) return null;
  return (state.messages[state.activeChatId] || []).find(message => (message.id || message.client_msg_id) === id) || null;
}

let longPressState = null;

function cancelLongPress() {
  if (longPressState?.timer) clearTimeout(longPressState.timer);
  longPressState = null;
}

function initMessageMenu() {
  els.messages.addEventListener('contextmenu', event => {
    const message = messageFromElement(event.target);
    if (!message || !replyTargetForMessage(message)) return;
    event.preventDefault();
    showMessageMenu(event.clientX, event.clientY, message);
  });
  els.messages.addEventListener('touchstart', event => {
    const message = messageFromElement(event.target);
    if (!message || !replyTargetForMessage(message)) return;
    const touch = event.touches[0];
    cancelLongPress();
    longPressState = {
      x: touch.clientX,
      y: touch.clientY,
      message,
      timer: setTimeout(() => {
        showMessageMenu(longPressState.x, longPressState.y, longPressState.message);
        longPressState = null;
      }, 500)
    };
  }, { passive: true });
  els.messages.addEventListener('touchmove', event => {
    if (!longPressState) return;
    const touch = event.touches[0];
    if (Math.hypot(touch.clientX - longPressState.x, touch.clientY - longPressState.y) > 10) cancelLongPress();
  }, { passive: true });
  els.messages.addEventListener('touchend', cancelLongPress, { passive: true });
  els.messages.addEventListener('touchcancel', cancelLongPress, { passive: true });
  els.messages.addEventListener('scroll', closeMessageMenu, { passive: true });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') closeMessageMenu();
  });
}

async function sendCurrentMessage(event) {
  event.preventDefault();
  const chat = activeChat();
  const text = els.messageInput.value;
  if (!chat || !text.trim()) return;
  if ([...text].length > MAX_MESSAGE_CHARS) {
    setNotice('Сообщение слишком длинное для текстового формата. Отправьте его как файл.', true);
    return;
  }
  const replyTarget = activeReplyTarget(chat);
  const replyTo = replyTarget ? buildReplyToPayload(replyTarget) : null;
  const extra = replyTo ? { replyTo } : {};
  try {
    const plaintextBytes = encodeTextPayload(text, replyTo);
    const prepared = await prepareEncryptedMessage(chat, plaintextBytes, 'text', mentionsFromText(text, chat));
    await queueMessage(chat, prepared.payload, text, 'text', extra);
    els.messageInput.value = '';
    cancelReply();
    updateComposer();
  } catch (error) {
    if (isOfflineLikeError(error)) {
      await queueDraftMessage(chat, text, 'text', extra);
      els.messageInput.value = '';
      cancelReply();
      updateComposer();
      return;
    }
    handleEncryptionOrSendError(error, chat);
  }
}

function handleEncryptionOrSendError(error, chat) {
  if (error.keyWarnings) {
    state.keyWarnings[chat.id] = error.keyWarnings;
    renderKeyWarning();
    console.warn(error.message);
    setNotice(error.message, true);
    return;
  }
  showError(error);
}

function updateComposer() {
  const length = [...els.messageInput.value].length;
  els.sendButton.disabled = !activeChat();
  els.messageInput.style.height = 'auto';
  els.messageInput.style.height = `${Math.min(Math.max(els.messageInput.scrollHeight, 38), 132)}px`;
  els.charCounter.textContent = `${length}/${MAX_MESSAGE_CHARS}`;
  els.charCounter.hidden = length < 3500;
  els.charCounter.classList.toggle('error-text', length > MAX_MESSAGE_CHARS);
  els.convertLongButton.hidden = length <= MAX_MESSAGE_CHARS;
  els.messageInput.classList.toggle('meta-visible', length >= 3500);
}

async function sendLongTextAsFile() {
  const text = els.messageInput.value;
  if (!text) return;
  const file = new File([text], `message-${new Date().toISOString().slice(0, 19)}.txt`, { type: 'text/plain' });
  await sendEncryptedFile(file);
  els.messageInput.value = '';
  updateComposer();
}

async function sendSelectedFile() {
  const file = els.fileInput.files?.[0];
  els.fileInput.value = '';
  if (file) await sendEncryptedFile(file);
}

function safeAttachmentName(name) {
  const cleaned = String(name || 'file').split(/[\\/]/).pop().trim() || 'file';
  return [...cleaned].slice(0, 255).join('');
}

function mimeWithoutParameters(type) {
  const mime = String(type || '').split(';', 1)[0].trim().toLowerCase();
  return mime || 'application/octet-stream';
}

async function sendEncryptedFile(file) {
  const chat = activeChat();
  if (!chat) return;
  if (file.size + 16 > MAX_FILE_BYTES) {
    setNotice('Файл превышает 25 МБ с учётом шифрования', true);
    return;
  }
  try {
    if (chat.serverExists === false) await refreshChatDetail(chat);
    if (chat.serverExists === false) {
      throw new Error('В новом личном чате сначала отправьте текстовое сообщение: сервер принимает файлы только в уже существующем чате');
    }
    await trustedDevicesForUsers(await participantIdsForChat(chat));
    setNotice('Шифрование и загрузка файла…');
    const clientMsgId = randomId();
    const fileBytes = new Uint8Array(await file.arrayBuffer());
    const fileAad = fileAdditionalData(chat.id, clientMsgId, state.deviceId);
    const fileEncryption = await encryptBytes(fileBytes, fileAad);
    const encryptedFileBytes = base64ToBytes(fileEncryption.data);
    const fileKeyBytes = await exportAesKeyBytes(fileEncryption.key);
    const mime = mimeWithoutParameters(file.type);
    const form = new FormData();
    form.set('chat_id', canonicalChatId(chat.id));
    form.set('declared_type', mime);
    form.set('file', new Blob([encryptedFileBytes], { type: 'application/octet-stream' }), 'encrypted-blob');
    const uploaded = await api('/files', { method: 'POST', body: form });
    if (uploaded.size !== undefined && Number(uploaded.size) !== encryptedFileBytes.length) {
      throw new Error('Сервер подтвердил размер файла, отличающийся от загруженного');
    }
    const metadata = {
      v: 1,
      kind: 'file',
      file_id: canonicalUuid(uploaded.file_id, 'file_id'),
      name: safeAttachmentName(file.name),
      mime,
      size: file.size,
      file_key: bytesToBase64(fileKeyBytes),
      file_iv: fileEncryption.iv
    };
    const replyTarget = activeReplyTarget(chat);
    const replyTo = replyTarget ? buildReplyToPayload(replyTarget) : null;
    const metadataBytes = encodeFilePayload(metadata, replyTo);
    const prepared = await prepareEncryptedMessage(chat, metadataBytes, 'file', [], clientMsgId);
    await queueMessage(chat, prepared.payload, `Файл: ${metadata.name} (${formatBytes(file.size)})`, 'file', {
      fileMeta: metadata,
      ...(replyTo ? { replyTo } : {})
    });
    cancelReply();
    setNotice('Файл отправлен');
  } catch (error) {
    handleEncryptionOrSendError(error, chat);
  }
}

async function downloadFile(message) {
  try {
    const metadata = state.fileMeta[message.id];
    const key = state.fileKeys[message.id];
    if (!metadata || !key) throw new Error('Метаданные файла недоступны');
    const encryptedBlob = await api(`/files/${encodeURIComponent(metadata.file_id)}`, { responseType: 'blob' });
    const encryptedBytes = new Uint8Array(await encryptedBlob.arrayBuffer());
    if (encryptedBytes.length !== metadata.size + 16) throw new Error('Длина зашифрованного файла не соответствует метаданным');
    const plaintext = await decryptBytes(
      key,
      bytesToBase64(encryptedBytes),
      metadata.file_iv,
      fileAdditionalData(message.chat_id, message.client_msg_id, message.sender_device_id)
    );
    if (plaintext.length !== metadata.size) throw new Error('Расшифрованная длина файла не соответствует метаданным');
    const blob = new Blob([plaintext], { type: metadata.mime || 'application/octet-stream' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = safeAttachmentName(metadata.name || 'file');
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  } catch (error) {
    showError(error);
  }
}

function renderKeyWarning() {
  const chat = activeChat();
  const warnings = chat ? state.keyWarnings[chat.id] : null;
  els.keyWarning.hidden = !warnings?.length;
  if (warnings?.length) {
    const details = warnings.map(warning => {
      const owner = warning.userId === state.user?.id ? 'вашего аккаунта' : `пользователя ${usernameById(warning.userId)}`;
      const kind = warning.kind === 'changed' ? 'Заменён ключ' : 'Новое устройство';
      return `${kind} ${owner}: device ${String(warning.deviceId).slice(0, 8)}…, fingerprint ${formatFingerprint(warning.fingerprint)}`;
    }).join('\n');
    els.keyWarningText.textContent = `Отправка заблокирована до явной проверки. Сверьте отпечатки по независимому каналу:\n${details}`;
  }
}

async function trustChangedKeys() {
  const chat = activeChat();
  const warnings = chat ? state.keyWarnings[chat.id] : [];
  for (const warning of warnings || []) {
    const trustId = trustIdFor(warning.userId, warning.deviceId);
    const existing = await dbGet('trust', trustId);
    await dbPut('trust', {
      id: trustId,
      server: state.apiUrl,
      ownerUserId: state.user.id,
      ownerDeviceId: state.deviceId,
      userId: warning.userId,
      deviceId: warning.deviceId,
      fingerprint: warning.fingerprint,
      firstSeenAt: existing?.firstSeenAt || Date.now(),
      approvedAt: Date.now(),
      pendingApproval: false
    });
  }
  if (chat) delete state.keyWarnings[chat.id];
  renderKeyWarning();
  setNotice('Новые ключи отмечены как доверенные');
}

function websocketUrl() {
  const url = new URL(state.apiUrl);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = `${url.pathname.replace(/\/+$/, '')}/ws`;
  url.search = '';
  return url.toString();
}

function scheduleWsReconnect() {
  if (state.wsManualClose || !state.accessToken) return;
  clearTimeout(state.wsReconnectTimer);
  const delay = Math.min(state.wsBackoff, 30000);
  state.wsBackoff = Math.min(state.wsBackoff * 2, 30000);
  state.wsReconnectTimer = setTimeout(connectWs, delay);
}

function setConnectionStatus(status) {
  if (!els.connectionStatus) return;
  els.connectionStatus.classList.remove('status-connected', 'status-connecting', 'status-reconnecting', 'status-disconnected');
  els.connectionStatus.classList.add(`status-${status}`);
}

function connectWs() {
  if (!state.accessToken || (state.ws && [WebSocket.CONNECTING, WebSocket.OPEN].includes(state.ws.readyState))) return;
  state.wsConnectionId += 1;
  clearTimeout(state.wsReconnectTimer);
  clearTimeout(state.wsConnectTimeout);
  state.wsManualClose = false;
  state.wsAuthenticated = false;
  els.wsStatus.textContent = 'Подключение…';
  setConnectionStatus('connecting');
  let ws;
  try {
    ws = new WebSocket(websocketUrl());
  } catch (error) {
    console.error(error);
    els.connectionBanner.hidden = false;
    setConnectionStatus('disconnected');
    scheduleWsReconnect();
    return;
  }
  state.ws = ws;
  state.wsConnectTimeout = setTimeout(() => {
    if (state.ws !== ws || (ws.readyState === WebSocket.OPEN && state.wsAuthenticated)) return;
    state.ws = null;
    state.wsAuthenticated = false;
    clearInterval(state.wsPingTimer);
    try { ws.close(); } catch { /* сокет уже закрывается */ }
    els.wsStatus.textContent = 'Переподключение…';
    els.connectionBanner.hidden = false;
    setConnectionStatus('reconnecting');
    scheduleWsReconnect();
  }, 10000);
  ws.addEventListener('open', () => {
    if (state.ws !== ws) return;
    try {
      sendWs('auth', { token: state.accessToken });
    } catch (error) {
      console.error(error);
      ws.close();
    }
  });
  ws.addEventListener('message', event => {
    if (state.ws !== ws) return;
    try {
      handleWsEnvelope(JSON.parse(event.data));
    } catch (error) {
      console.error(error);
    }
  });
  ws.addEventListener('close', event => {
    if (state.ws !== ws) return;
    state.ws = null;
    state.wsAuthenticated = false;
    clearTimeout(state.wsConnectTimeout);
    clearInterval(state.wsPingTimer);
    els.wsStatus.textContent = state.wsManualClose ? 'Отключено' : 'Переподключение…';
    setConnectionStatus(state.wsManualClose ? 'disconnected' : 'reconnecting');
    if (!state.wsManualClose && state.accessToken) {
      els.connectionBanner.hidden = false;
      if (event.code === 4429) setNotice('Превышен лимит отправки сообщений. Подождите около минуты.', true);
      else if (event.code === 4401) setNotice('Сессия WebSocket истекла. Обновляется токен…', true);
      else if (event.code === 4403) setNotice('Устройство или Origin отклонены сервером.', true);
      if (event.code === 4401) {
        refreshAccessToken()
          .then(() => connectWs())
          .catch(error => {
            handleRefreshFailure(error);
            scheduleWsReconnect();
          });
      } else {
        scheduleWsReconnect();
      }
    }
  });
  ws.addEventListener('error', () => {
    if (state.ws === ws) {
      els.wsStatus.textContent = 'Ошибка соединения';
      setConnectionStatus('disconnected');
    }
  });
}

function disconnectWs(manual = false) {
  state.wsManualClose = manual;
  clearTimeout(state.wsReconnectTimer);
  clearTimeout(state.wsConnectTimeout);
  clearInterval(state.wsPingTimer);
  if (state.ws) state.ws.close();
  state.ws = null;
  state.wsAuthenticated = false;
  if (manual) {
    els.wsStatus.textContent = 'Отключено';
    els.connectionBanner.hidden = true;
    setConnectionStatus('disconnected');
  }
}

function sendWs(type, payload = {}) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) throw new Error('WebSocket не подключён');
  const envelope = { type, id: randomId(), payload };
  state.ws.send(JSON.stringify(envelope));
  return envelope.id;
}

function handleWsEnvelope(envelope) {
  const type = envelope.type;
  const payload = envelope.payload || {};
  switch (type) {
    case 'auth_ok': {
      let authUserId = null;
      let authDeviceId = null;
      try {
        authUserId = canonicalUuid(payload.user_id, 'user_id');
        authDeviceId = canonicalUuid(payload.device_id, 'device_id');
      } catch {
        authUserId = null;
      }
      if (!authUserId || authUserId !== state.user?.id || authDeviceId !== state.deviceId) {
        state.wsManualClose = true;
        try { state.ws?.close(); } catch { /* сокет уже закрывается */ }
        setNotice('WebSocket подтвердил другого пользователя или устройство. Выполните вход заново.', true);
        return;
      }
      state.wsAuthenticated = true;
      state.wsBackoff = 1000;
      clearTimeout(state.wsConnectTimeout);
      els.connectionBanner.hidden = true;
      els.wsStatus.textContent = 'Подключено';
      setConnectionStatus('connected');
      if (Array.isArray(payload.online_list)) state.online = new Set(payload.online_list);
      else if (Array.isArray(payload.online_list?.user_ids)) state.online = new Set(payload.online_list.user_ids);
      renderUsers();
      clearInterval(state.wsPingTimer);
      state.wsPingTimer = setInterval(() => {
        try { sendWs('ping', {}); } catch { /* reconnect обработает close */ }
      }, 30000);
      void sendPendingMessages();
      void syncMissingEvents();
      break;
    }
    case 'token_expiring':
      refreshAccessToken().catch(handleRefreshFailure);
      break;
    case 'message_saved':
      void handleMessageSaved(payload);
      break;
    case 'message':
    case 'message_sync':
      void processIncomingMessage(payload, type);
      break;
    case 'status_update':
      applyStatusUpdate(payload);
      break;
    case 'presence':
      if (payload.online) state.online.add(payload.user_id);
      else state.online.delete(payload.user_id);
      renderUsers();
      break;
    case 'online_list':
      state.online = new Set(payload.user_ids || []);
      renderUsers();
      break;
    case 'unread_update':
      updateUnread(payload.chat_id, payload.count);
      break;
    case 'group_updated':
      void handleGroupUpdated(payload);
      break;
    case 'device_event':
      void handleDeviceEvent(payload);
      break;
    case 'notification':
      notifyUser(payload.body || 'Новое сообщение', payload.chat_id, payload.mention, payload.message_id);
      break;
    case 'error':
      handleWsError(envelope, payload);
      break;
    case 'pubkey':
    case 'pubkey_saved':
    case 'pong':
      break;
    default:
      break;
  }
}

async function handleMessageSaved(payload) {
  const clientMsgId = payload.client_msg_id;
  const pending = state.pending.get(clientMsgId);
  const chatId = canonicalChatId(payload.chat_id || pending?.chatId);
  if (pending) {
    state.pending.delete(clientMsgId);
    await dbDelete('pending', clientMsgId);
    const message = normalizeMessage({
      id: payload.message_id,
      chat_id: chatId,
      sender_id: state.user.id,
      sender_device_id: state.deviceId,
      client_msg_id: clientMsgId,
      seq: payload.seq,
      type: pending.type,
      status: payload.status || 'sent',
      created_at: payload.created_at,
      available: true
    });
    state.plaintext[message.id] = pending.plaintext;
    if (pending.replyTo) state.replyTo[message.id] = pending.replyTo;
    if (pending.fileMeta) {
      state.fileMeta[message.id] = pending.fileMeta;
      state.fileKeys[message.id] = await importAesKeyBytes(base64ToBytes(pending.fileMeta.file_key));
      const list = state.messages[chatId] || [];
      const local = list.find(item => item.id === clientMsgId);
      if (local) local.id = message.id;
    }
    const chat = state.chats.find(item => item.id === chatId);
    if (chat) chat.serverExists = true;
    const list = state.messages[chatId] || [];
    const index = list.findIndex(item => item.id === clientMsgId);
    if (index >= 0) list[index] = message;
    else mergeMessages(chatId, [message]);
    if (chatId === state.activeChatId) renderMessages(true);
    if (pending.offlineDraft) setNotice('Отложенное сообщение отправлено');
  }
  scheduleChatsReload();
}

async function processIncomingMessage(payload, eventType = 'message') {
  const message = normalizeMessage(payload);
  if (!message.id || !message.chat_id) return;
  const mergeResult = mergeMessages(message.chat_id, [message]);
  const decrypted = await decryptMessage(message);
  if (eventType === 'message') {
    try { sendWs('ack', { message_id: message.id }); } catch { /* будет повторная синхронизация */ }
  }
  const chat = state.chats.find(item => item.id === message.chat_id);
  if (message.chat_id === state.activeChatId) {
    if (mergeResult.added || mergeResult.changed || decrypted) renderMessages(Boolean(mergeResult.added));
    if (mergeResult.added || Number(chat?.unread_count || 0) > 0) markActiveChatRead();
  } else if (mergeResult.added) {
    incrementUnread(message.chat_id);
  }
  const muted = chat?.notifications_muted;
  const mention = (message.mentions || []).includes(state.user?.id);
  if (mergeResult.added && eventType === 'message' && (!muted || mention)) notifyUser('Новое сообщение', message.chat_id, mention, message.id);
  if (mergeResult.added || mergeResult.changed) scheduleChatsReload();
}

async function retryPendingAfterKeyMismatch(pending) {
  try {
    const chat = state.chats.find(item => item.id === pending.chatId);
    if (!chat) throw new Error('Чат для повторной отправки не найден');
    if (chat.type === 'group') await loadGroupDetail(chat.id);
    else await refreshChatDetail(chat);

    const alreadySaved = await findPendingInHistory(chat, pending);
    if (alreadySaved) {
      state.pending.delete(pending.clientMsgId);
      await dbDelete('pending', pending.clientMsgId);
      mergeMessages(chat.id, [alreadySaved]);
      if (!state.plaintext[alreadySaved.id]) state.plaintext[alreadySaved.id] = pending.plaintext;
      await decryptMessage(alreadySaved);
      chat.serverExists = true;
      if (chat.id === state.activeChatId) renderMessages(true);
      setNotice('Предыдущая попытка уже была сохранена сервером; повторное сообщение не создано');
      return;
    }

    const bytes = pending.type === 'file' && pending.fileMeta
      ? encodeFilePayload(pending.fileMeta, pending.replyTo || null)
      : encodeTextPayload(pending.plaintext, pending.replyTo || null);
    const mentions = pending.payload?.mentions || mentionsFromText(pending.plaintext, chat);
    const prepared = await prepareEncryptedMessage(chat, bytes, pending.type, mentions, pending.clientMsgId);
    prepared.payload.client_msg_id = pending.clientMsgId;
    pending.payload = prepared.payload;
    pending.status = 'pending';
    pending.requestId = null;
    await dbPut('pending', pending);
    sendPendingMessage(pending);
    setNotice('Ключи обновлены, сообщение отправлено повторно');
  } catch (error) {
    await markPendingFailed(pending, 'rebuild');
    if (error.keyWarnings) {
      state.keyWarnings[pending.chatId] = error.keyWarnings;
      if (pending.chatId === state.activeChatId) renderKeyWarning();
    }
    showError(error);
  }
}

async function findPendingInHistory(chat, pending) {
  let cursor = null;
  for (let page = 0; page < 10; page += 1) {
    const params = new URLSearchParams({ chat_id: canonicalChatId(chat.id), limit: '200' });
    if (cursor) params.set('before', cursor);
    let data;
    try {
      data = await api(`/history?${params}`);
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) return null;
      throw error;
    }
    const found = itemsOf(data, 'items', 'messages')
      .map(normalizeMessage)
      .find(message => message.client_msg_id === pending.clientMsgId && message.sender_device_id === pending.deviceId);
    if (found) return found;
    cursor = data.next_cursor || null;
    if (!cursor) break;
  }
  return null;
}

function applyStatusUpdate(payload) {
  const list = state.messages[payload.chat_id] || [];
  const message = list.find(item => item.id === payload.message_id);
  if (!message) return;
  const rank = { sent: 0, delivered: 1, read: 2 };
  const changed = (rank[payload.status] || 0) > (rank[message.status] || 0);
  if (changed) {
    message.status = payload.status;
    message.status_by = payload.by;
    if (payload.chat_id === state.activeChatId && !updateRenderedMessage(message)) renderMessages();
    scheduleChatsReload();
  }
}

function updateUnread(chatId, count) {
  const chat = state.chats.find(item => item.id === chatId);
  if (chat) {
    chat.unread_count = Number(count || 0);
    renderChats();
    updateDocumentTitle();
  }
}

function incrementUnread(chatId) {
  const chat = state.chats.find(item => item.id === chatId);
  if (chat) updateUnread(chatId, Number(chat.unread_count || 0) + 1);
}

function updateDocumentTitle() {
  const total = state.chats.reduce((sum, chat) => sum + Number(chat.unread_count || 0), 0);
  document.title = total ? `(${total}) Amini` : 'Amini — защищённый мессенджер';
}

function markActiveChatRead() {
  const chat = activeChat();
  if (!chat || !state.wsAuthenticated) return;
  const list = state.messages[chat.id] || [];
  const latest = [...list].reverse().find(message => message.id && !message.pending);
  if (!latest) return;
  if (Number(chat.unread_count || 0) === 0 && latest.sender_id === state.user?.id) return;
  try {
    sendWs('read', { chat_id: chat.id, up_to_message_id: latest.id });
    updateUnread(chat.id, 0);
  } catch {
    // Отправим после переподключения.
  }
}

function syncMetaKey() {
  return `lastSeq:${state.apiUrl}:${state.user?.id}:${state.deviceId}`;
}

async function syncMissingEvents() {
  if (!state.accessToken) return;
  if (state.syncPromise) return state.syncPromise;
  state.syncPromise = performSyncMissingEvents().finally(() => {
    state.syncPromise = null;
  });
  return state.syncPromise;
}

async function performSyncMissingEvents() {
  const syncToken = state.accessToken;
  const metaKey = syncMetaKey();
  const stored = Number(await getMeta(metaKey) || 0);
  let since = stored;
  try {
    for (let page = 0; page < 100; page += 1) {
      if (!state.accessToken || state.accessToken !== syncToken) return;
      const data = await api(`/sync?since_seq=${since}&limit=200`);
      for (const event of itemsOf(data, 'events')) {
        if (!state.accessToken || state.accessToken !== syncToken) return;
        await processSyncEvent(event);
        since = Math.max(since, Number(event.seq || 0));
      }
      if (data.last_seq) since = Math.max(since, Number(data.last_seq));
      if (!state.accessToken || state.accessToken !== syncToken) return;
      await setMeta(metaKey, since);
      state.lastSeq = since;
      if (!data.has_more) break;
    }
  } catch (error) {
    console.error(error);
  }
}

async function processSyncEvent(event) {
  const type = event.type;
  const payload = event.payload || {};
  if (type === 'message' || type === 'message_sync') await processIncomingMessage(payload, type);
  else if (type === 'status_update') applyStatusUpdate(payload);
  else if (type === 'unread_update') updateUnread(payload.chat_id, payload.count);
  else if (type === 'group_updated') await handleGroupUpdated(payload);
  else if (type === 'device_event') await handleDeviceEvent(payload, false);
}

async function handleGroupUpdated(payload) {
  await loadChats();
  if (payload.chat_id === state.activeChatId) {
    await loadGroupDetail(payload.chat_id).catch(() => null);
    renderChatHeader();
  }
}

async function handleDeviceEvent(payload, notify = true) {
  await loadDevices(false).catch(() => null);
  if (notify) setNotice(payload.event === 'device_revoked' ? 'Устройство отозвано' : 'Изменился список устройств или ключей');
  if ((payload.device_id || payload.deviceId) === state.deviceId && payload.event === 'device_revoked') {
    clearSessionMemory();
    renderAuthVisibility();
    setNotice('Это устройство было отозвано. Войдите снова.', true);
  }
}

function handleWsError(envelope, payload) {
  const code = payload.code || 'WS_ERROR';
  const pending = [...state.pending.values()].find(item => item.requestId === envelope.id);
  if (code === 'KEY_MISMATCH') {
    if (pending) void retryPendingAfterKeyMismatch(pending);
    else setNotice('Состав ключей изменился. Обновите ключи и повторите отправку.', true);
    return;
  }
  if (pending) {
    void markPendingFailed(pending, 'rejected');
  }
  if (code === 'MESSAGE_TOO_LONG') setNotice('Сообщение слишком длинное. Отправьте его файлом.', true);
  else setNotice(payload.message || `WebSocket error: ${code}`, true);
}

let chatsReloadTimer = null;
function scheduleChatsReload() {
  clearTimeout(chatsReloadTimer);
  chatsReloadTimer = setTimeout(() => loadChats().catch(() => null), 300);
}

async function toggleMute() {
  const chat = activeChat();
  if (!chat) return;
  try {
    await api(`/chats/${encodeURIComponent(chat.id)}/notifications`, {
      method: 'PATCH',
      body: { muted: !chat.notifications_muted }
    });
    chat.notifications_muted = !chat.notifications_muted;
    renderChats();
    renderChatHeader();
  } catch (error) {
    showError(error);
  }
}

function openGroupDialog() {
  els.groupError.textContent = '';
  els.groupName.value = '';
  els.groupMembers.replaceChildren();
  for (const user of state.users.slice(0, 50)) {
    const label = node('label');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = user.id;
    label.append(checkbox, document.createTextNode(user.username));
    els.groupMembers.append(label);
  }
  if (!els.groupDialog.open) els.groupDialog.showModal();
}

async function createGroup(event) {
  event.preventDefault();
  const memberIds = [...els.groupMembers.querySelectorAll('input:checked')].map(input => input.value);
  const name = els.groupName.value.trim();
  if (!name) return;
  try {
    const data = await api('/groups', {
      method: 'POST',
      body: { name, member_ids: memberIds }
    });
    els.groupDialog.close();
    await loadChats();
    if (data.chat_id) await selectChat(data.chat_id);
  } catch (error) {
    showError(error, els.groupError);
  }
}

async function openGroupDetails() {
  const chat = activeChat();
  if (!chat || chat.type !== 'group') return;
  try {
    const members = await loadGroupDetail(chat.id);
    els.detailsPane.replaceChildren();
    const header = node('div', 'details-header');
    header.append(node('h2', '', chatDisplayName(chat)));
    header.append(makeButton('Закрыть', () => { els.detailsPane.hidden = true; }));
    els.detailsPane.append(header);
    const currentRole = members.find(member => member.user_id === state.user.id)?.role || 'member';
    for (const member of members) {
      const row = node('div', 'member-row');
      row.append(node('strong', '', member.username || member.user_id), node('div', 'muted', `${member.role} · ${member.user_id}`));
      const actions = node('div', 'member-actions');
      if (['owner', 'admin'].includes(currentRole) && member.user_id !== state.user.id) {
        actions.append(makeButton(member.role === 'admin' ? 'Сделать member' : 'Сделать admin', () => void changeMemberRole(chat.id, member)));
        actions.append(makeButton('Исключить', () => void removeGroupMember(chat.id, member), 'danger'));
      }
      const fingerprints = node('div', 'fingerprint member-fingerprints');
      fingerprints.hidden = true;
      const toggle = makeButton('!', () => void toggleMemberFingerprints(toggle, fingerprints, member.user_id), 'fingerprint-toggle');
      toggle.title = 'Отпечатки ключей';
      toggle.setAttribute('aria-label', `Отпечатки ключей: ${member.username || member.user_id}`);
      toggle.setAttribute('aria-expanded', 'false');
      actions.prepend(toggle);
      row.append(actions, fingerprints);
      els.detailsPane.append(row);
    }
    if (['owner', 'admin'].includes(currentRole)) {
      const select = document.createElement('select');
      for (const user of state.users.filter(user => !members.some(member => member.user_id === user.id))) {
        const option = document.createElement('option');
        option.value = user.id;
        option.textContent = user.username;
        select.append(option);
      }
      if (select.options.length) {
        const addButton = makeButton('Добавить участника', () => void addGroupMember(chat.id, select.value));
        els.detailsPane.append(node('h3', '', 'Добавить'), select, addButton);
      } else {
        els.detailsPane.append(node('p', 'muted', 'Все пользователи из загруженного списка уже участвуют в группе.'));
      }
    }
    els.detailsPane.hidden = false;
  } catch (error) {
    showError(error);
  }
}

async function toggleMemberFingerprints(button, target, userId) {
  const opening = target.hidden;
  target.hidden = !opening;
  button.setAttribute('aria-expanded', String(opening));
  button.classList.toggle('active', opening);
  if (!opening || target.dataset.loaded) return;
  target.textContent = 'Загрузка отпечатков…';
  try {
    const keys = await fetchUserKeys(userId);
    target.textContent = keys.length
      ? `Отпечатки: ${keys.map(key => formatFingerprint(key.fingerprint)).join(' · ')}`
      : 'Активные ключи отсутствуют';
    target.dataset.loaded = '1';
  } catch {
    target.textContent = 'Не удалось загрузить отпечатки';
  }
}

async function addGroupMember(chatId, userId) {
  if (!userId) return;
  try {
    await api(`/groups/${encodeURIComponent(chatId)}/members`, { method: 'POST', body: { user_id: userId, role: 'member' } });
    await openGroupDetails();
  } catch (error) { showError(error); }
}

async function removeGroupMember(chatId, member) {
  if (!confirm(`Исключить ${member.username || member.user_id} из группы?`)) return;
  try {
    await api(`/groups/${encodeURIComponent(chatId)}/members/${encodeURIComponent(member.user_id)}`, { method: 'DELETE' });
    await openGroupDetails();
    await loadChats();
  } catch (error) { showError(error); }
}

async function changeMemberRole(chatId, member) {
  try {
    await api(`/groups/${encodeURIComponent(chatId)}/members/${encodeURIComponent(member.user_id)}`, {
      method: 'PATCH',
      body: { role: member.role === 'admin' ? 'member' : 'admin' }
    });
    await openGroupDetails();
  } catch (error) { showError(error); }
}

async function searchLocalMessages() {
  const query = els.messageSearch.value.trim().toLowerCase();
  document.querySelectorAll('.message.highlight').forEach(item => item.classList.remove('highlight'));
  state.searchMatches = [];
  state.searchIndex = -1;
  if (!query || !state.activeChatId) {
    els.searchStatus.textContent = '';
    return;
  }
  const indexedTexts = await dbGetAll('texts');
  const inScope = item => item.server === state.apiUrl && item.userId === state.user?.id && item.deviceId === state.deviceId;
  for (const row of indexedTexts.filter(item => inScope(item) && item.chatId === state.activeChatId)) {
    if (!state.plaintext[row.messageId]) state.plaintext[row.messageId] = row.text;
  }
  const matches = (state.messages[state.activeChatId] || []).filter(message => (state.plaintext[message.id] || '').toLowerCase().includes(query));
  state.searchMatches = matches;
  els.searchStatus.textContent = matches.length ? `Найдено: ${matches.length}` : 'Не найдено';
  if (matches.length) {
    const element = document.querySelector(`[data-message-id="${escapeId(matches[0].id)}"]`);
    element?.classList.add('highlight');
    element?.scrollIntoView({ block: 'center' });
  }
}

const notifiedMessageIds = new Set();

function markMessageNotified(messageId) {
  if (!messageId) return true;
  if (notifiedMessageIds.has(messageId)) return false;
  notifiedMessageIds.add(messageId);
  if (notifiedMessageIds.size > 300) {
    notifiedMessageIds.delete(notifiedMessageIds.values().next().value);
  }
  return true;
}

function notifyUser(text, chatId = null, mention = false, messageId = null) {
  updateDocumentTitle();
  if (!markMessageNotified(messageId)) return;
  if (document.visibilityState === 'visible' && chatId === state.activeChatId) return;
  playNotificationSound(mention);
  if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
    const tag = messageId ? `amini-msg:${messageId}` : `amini-chat:${chatId || 'amini'}`;
    const notification = new Notification('Amini', { body: text, tag });
    notification.onclick = () => {
      window.focus();
      if (chatId) void selectChat(chatId);
    };
  }
}

function playNotificationSound(mention = false) {
  try {
    const Context = window.AudioContext || window.webkitAudioContext;
    if (!Context) return;
    const context = new Context();
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    oscillator.frequency.value = mention ? 880 : 620;
    gain.gain.value = 0.035;
    oscillator.connect(gain).connect(context.destination);
    oscillator.start();
    oscillator.stop(context.currentTime + 0.12);
    oscillator.onended = () => context.close();
  } catch {
    // Звук может быть заблокирован до пользовательского жеста.
  }
}

async function setPushEnabled(enabled) {
  els.notificationsToggle.disabled = true;
  try {
    if (!enabled) {
      if (state.pushSubscription) {
        await state.pushSubscription.unsubscribe();
        await api('/push/subscribe', { method: 'DELETE' }).catch(() => null);
        state.pushSubscription = null;
      }
    } else if (!state.pushSubscription) {
      const permission = await Notification.requestPermission();
      if (permission !== 'granted') throw new Error('Разрешение на уведомления не выдано');
      const registration = await navigator.serviceWorker.ready;
      const pushConfig = await api('/push/config');
      if (pushConfig.enabled) {
        const applicationServerKey = vapidPublicKeyBytes(pushConfig.vapid_public_key);
        state.pushSubscription = await subscribePush(registration, applicationServerKey);
      }
    }
  } catch (error) {
    showError(error);
  } finally {
    await refreshPushState().catch(() => {
      els.notificationsToggle.disabled = false;
      updatePushToggle();
    });
  }
}

async function subscribePush(registration, applicationServerKey) {
  let subscription = await registration.pushManager.getSubscription();
  if (subscription && !pushSubscriptionHasKey(subscription, applicationServerKey)) {
    await subscription.unsubscribe();
    subscription = null;
  }
  if (!subscription) {
    subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey
    });
  }
  const json = subscription.toJSON();
  if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) throw new Error('Браузер вернул неполную Push-подписку');
  await api('/push/subscribe', {
    method: 'POST',
    body: { endpoint: json.endpoint, keys: json.keys }
  });
  return subscription;
}

function updatePushToggle() {
  els.notificationsToggle.checked = Boolean(state.pushSubscription);
}

async function refreshPushState() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    els.pushStatus.textContent = 'Web Push не поддерживается браузером';
    els.notificationsToggle.disabled = true;
    return;
  }
  els.notificationsToggle.disabled = false;
  try {
    const registration = await navigator.serviceWorker.ready;
    state.pushSubscription = await registration.pushManager.getSubscription();
    const pushConfig = await api('/push/config');
    if (!pushConfig.enabled) {
      els.pushStatus.textContent = state.pushSubscription
        ? 'Push включён в браузере, но Web Push отключён на сервере'
        : 'Web Push отключён на сервере';
      els.notificationsToggle.disabled = !state.pushSubscription;
      updatePushToggle();
      return;
    }
    const applicationServerKey = vapidPublicKeyBytes(pushConfig.vapid_public_key);
    const currentKey = state.pushSubscription ? pushSubscriptionKeyBytes(state.pushSubscription) : null;
    if (currentKey && !constantTimeEqualBytes(currentKey, applicationServerKey)) {
      els.pushStatus.textContent = 'Обновление Push-подписки…';
      state.pushSubscription = await subscribePush(registration, applicationServerKey);
    }
    els.notificationsToggle.disabled = false;
    els.pushStatus.textContent = state.pushSubscription ? 'Push включён' : 'Push отключён';
  } catch {
    els.pushStatus.textContent = 'Не удалось проверить состояние Push';
  }
  updatePushToggle();
}

function pushSubscriptionKeyBytes(subscription) {
  const key = subscription.options?.applicationServerKey;
  if (!key) return null;
  if (key instanceof ArrayBuffer) return new Uint8Array(key);
  if (ArrayBuffer.isView(key)) return new Uint8Array(key.buffer, key.byteOffset, key.byteLength);
  return null;
}

function pushSubscriptionHasKey(subscription, applicationServerKey) {
  const keyBytes = pushSubscriptionKeyBytes(subscription);
  return Boolean(keyBytes) && constantTimeEqualBytes(keyBytes, applicationServerKey);
}

function vapidPublicKeyBytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Backend вернул некорректный VAPID public key');
  }
  const bytes = urlBase64ToUint8Array(value);
  if (bytes.length !== 65 || bytes[0] !== 4) throw new Error('Backend вернул некорректный VAPID public key');
  return bytes;
}

function urlBase64ToUint8Array(value) {
  const padding = '='.repeat((4 - value.length % 4) % 4);
  const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(base64);
}

async function loadDevices(showErrors = true) {
  if (!state.accessToken) return;
  try {
    const data = await api('/devices');
    state.devices = itemsOf(data, 'items', 'devices');
    renderDevices();
  } catch (error) {
    if (showErrors) showError(error);
  }
}

function renderDevices() {
  els.devicesList.replaceChildren();
  if (!state.devices.length) {
    els.devicesList.append(node('div', 'empty-state', 'Устройства не найдены'));
    return;
  }
  for (const device of state.devices) {
    const id = device.device_id || device.id;
    const row = node('div', 'device-row');
    const revoked = Boolean(device.revoked_at);
    row.append(
      node('strong', '', `${device.name || 'Устройство'}${id === state.deviceId ? ' · текущее' : ''}`),
      node('div', 'muted', `${String(id).slice(0, 8)} · ${revoked ? 'отозвано' : 'active'} · ${formatTime(device.last_seen_at || device.created_at)}`),
      node('div', 'fingerprint', formatFingerprint(device.fingerprint || ''))
    );
    const actions = node('div', 'device-actions');
    if (!revoked) {
      actions.append(makeButton('Переименовать', () => void renameDevice(device)));
      if (id !== state.deviceId) actions.append(makeButton('Отозвать', () => void revokeDevice(device), 'danger'));
    }
    row.append(actions);
    els.devicesList.append(row);
  }
}

async function renameDevice(device) {
  const id = device.device_id || device.id;
  const name = prompt('Название устройства', device.name || '');
  if (!name) return;
  try {
    await api(`/devices/${encodeURIComponent(id)}`, { method: 'PATCH', body: { name } });
    await loadDevices(false);
  } catch (error) { showError(error); }
}

async function revokeDevice(device) {
  const id = device.device_id || device.id;
  if (!confirm(`Отозвать устройство ${device.name || id}?`)) return;
  try {
    await api(`/devices/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadDevices(false);
  } catch (error) { showError(error); }
}

async function createBackup() {
  const password = els.backupPassword.value;
  if (password.length < 8) {
    els.backupStatus.textContent = 'Пароль backup должен быть не короче 8 символов';
    return;
  }
  try {
    const entries = await keyEntriesForDevice(state.deviceId);
    if (!entries.length) throw new Error('Нет ключей текущего устройства для backup');
    const blob = await createKeyBackup(entries, password, state.user.id, state.deviceId);
    await api(`/devices/${encodeURIComponent(state.deviceId)}/key-backup`, {
      method: 'PUT',
      body: { encrypted_blob: blob }
    });
    els.backupPassword.value = '';
    void refreshBackupList(false);
    els.backupStatus.textContent = 'Backup сохранён на сервере в формате amini-key-backup-1';
  } catch (error) { showError(error); }
}

async function refreshBackupList(showErrors = true) {
  if (!state.accessToken || state.backupListLoading) return;
  state.backupListLoading = true;
  els.refreshBackupsButton.disabled = true;
  els.backupListStatus.textContent = 'Загрузка списка backup…';
  const token = state.accessToken;
  try {
    const [data, devicesData] = await Promise.all([
      api('/me/key-backups'),
      api('/devices').catch(() => null)
    ]);
    if (!state.accessToken || state.accessToken !== token) return;
    const backups = itemsOf(data, 'items', 'backups');
    renderBackupChoices(backups, devicesData);
    state.backupListLoaded = true;
    els.backupListStatus.textContent = backups.length
      ? `Найдено копий: ${backups.length}. Можно выбрать несколько; при разных паролях восстановите их по отдельности.`
      : 'Backups не найдены';
  } catch (error) {
    if (!state.accessToken || state.accessToken !== token) return;
    state.backupListLoaded = false;
    state.backupChoices.clear();
    els.backupList.replaceChildren();
    if (showErrors) showError(error, els.backupListStatus);
    else els.backupListStatus.textContent = 'Не удалось загрузить список backup';
  } finally {
    if (state.accessToken === token) {
      state.backupListLoading = false;
      els.refreshBackupsButton.disabled = false;
    }
  }
}

function renderBackupChoices(backups, devicesData) {
  const selectedBefore = new Set(
    [...els.backupList.querySelectorAll('input[name="backupDevices"]:checked')].map(input => input.value)
  );
  const devices = new Map();
  for (const device of itemsOf(devicesData, 'items', 'devices')) {
    const id = device.device_id || device.id;
    if (id) devices.set(String(id).toLowerCase(), device);
  }
  state.backupChoices.clear();
  els.backupList.replaceChildren();
  for (const backup of backups) {
    const sourceDeviceId = canonicalUuid(backup.device_id || backup.deviceId, 'device_id');
    state.backupChoices.set(sourceDeviceId, backup);
    const device = devices.get(sourceDeviceId);
    const label = node('label', 'backup-option');
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.name = 'backupDevices';
    checkbox.value = sourceDeviceId;
    checkbox.checked = selectedBefore.has(sourceDeviceId) || (!selectedBefore.size && backups.length === 1);
    const body = node('span', 'backup-option-body');
    const title = `${device?.name || 'Устройство'}${sourceDeviceId === state.deviceId ? ' · текущее' : ''}`;
    const status = device ? (device.revoked_at ? 'отозвано' : 'активно') : 'нет в списке устройств';
    body.append(
      node('strong', '', title),
      node('span', 'muted', `ID: ${sourceDeviceId} · ${status}`),
      node('span', 'muted', `Создан: ${formatTime(backup.created_at)} · обновлён: ${formatTime(backup.updated_at)}`)
    );
    label.append(checkbox, body);
    els.backupList.append(label);
  }
}

async function startSelectedBackupRestore() {
  if (state.backupRestoreInProgress) {
    els.backupStatus.textContent = 'Восстановление backup уже выполняется';
    return;
  }
  if (!els.backupPassword.value) {
    els.backupStatus.textContent = 'Введите пароль backup';
    return;
  }
  if (!state.backupListLoaded) {
    els.backupStatus.textContent = state.backupListLoading
      ? 'Список backup загружается…'
      : 'Список backup не загружен';
    if (!state.backupListLoading) void refreshBackupList(true);
    return;
  }
  const selectedIds = [...els.backupList.querySelectorAll('input[name="backupDevices"]:checked')].map(input => input.value);
  const backups = selectedIds.map(id => state.backupChoices.get(id)).filter(Boolean);
  if (!backups.length) {
    els.backupStatus.textContent = 'Выберите хотя бы одну резервную копию';
    return;
  }
  await restoreBackup(backups);
}

async function restoreBackup(backups) {
  const password = els.backupPassword.value;
  if (!password) {
    els.backupStatus.textContent = 'Введите пароль backup';
    return;
  }
  if (state.backupRestoreInProgress) {
    els.backupStatus.textContent = 'Восстановление backup уже выполняется';
    return;
  }
  state.backupRestoreInProgress = true;
  els.restoreBackupButton.disabled = true;
  try {
    els.backupStatus.textContent = 'Расшифровка backup и восстановление…';
    let restoredCount = 0;
    let recoveredCount = 0;
    let skippedCount = 0;
    const errors = [];
    for (const backup of backups) {
      const sourceDeviceId = backup.device_id || backup.deviceId;
      try {
        const entries = await restoreKeyBackup(backup.encrypted_blob, password, state.user.id, sourceDeviceId);
        await saveRestoredKeyEntries(entries, sourceDeviceId);
        restoredCount += entries.length;
        if (canonicalUuid(sourceDeviceId, 'source_device_id') !== state.deviceId) {
          const recovery = await recoverHistoryFromSource(sourceDeviceId, entries);
          recoveredCount += recovery.accepted;
          skippedCount += recovery.skipped;
        }
      } catch (error) {
        errors.push(`${String(sourceDeviceId).slice(0, 8)}: ${error.message || String(error)}`);
      }
    }
    if (!restoredCount) throw new Error(errors[0] || 'Не удалось восстановить backup');
    const currentEntries = await keyEntriesForDevice(state.deviceId);
    const currentRaw = currentEntries.find(entry => entry.fingerprint === state.deviceKey?.fingerprint);
    if (currentRaw) state.deviceKey = await hydrateDeviceKeyEntry(currentRaw);
    els.backupPassword.value = '';
    for (const [messageId, text] of Object.entries(state.plaintext)) {
      if (text === DECRYPTION_FAILURE_TEXT) delete state.plaintext[messageId];
    }
    await loadChats();
    const chat = activeChat();
    if (chat) {
      await loadHistory(chat, true);
      renderMessages(true);
    }
    const parts = [`Восстановлено ключей: ${restoredCount}`];
    if (recoveredCount) parts.push(`перенесено конвертов: ${recoveredCount}`);
    if (skippedCount) parts.push(`пропущено элементов: ${skippedCount}`);
    if (errors.length) parts.push(`ошибки: ${errors.join('; ')}`);
    els.backupStatus.textContent = parts.join(', ');
  } catch (error) {
    showError(error, els.backupStatus);
  } finally {
    state.backupRestoreInProgress = false;
    els.restoreBackupButton.disabled = false;
  }
}

async function recoverHistoryFromSource(sourceDeviceId, sourceEntries) {
  const source = canonicalUuid(sourceDeviceId, 'source_device_id');
  if (!state.deviceKey?.publicKey || !state.deviceKey?.privateKey) throw new Error('Текущее устройство не имеет проверенной RSA-пары');
  const hydratedSourceEntries = [];
  for (const entry of sourceEntries) hydratedSourceEntries.push(await hydrateDeviceKeyEntry(entry));
  const progressKey = `recovery:${state.apiUrl}:${state.user.id}:${source}:${state.deviceId}:${state.deviceKey.fingerprint}`;
  const storedProgress = await getMeta(progressKey);
  let afterSeq = Number(storedProgress?.complete ? 0 : storedProgress?.afterSeq || 0);
  let accepted = 0;
  let skipped = 0;
  for (;;) {
    const previousAfterSeq = afterSeq;
    const params = new URLSearchParams({ source_device_id: source, after_seq: String(afterSeq), limit: '100' });
    const pageData = await api(`/history/recovery?${params}`);
    if (canonicalUuid(pageData.target_device_id, 'device_id') !== state.deviceId) {
      throw new Error('Recovery вернул другое целевое устройство');
    }
    if (String(pageData.target_fingerprint || '').toLowerCase() !== state.deviceKey.fingerprint) {
      throw new Error('Recovery вернул неверный fingerprint целевого устройства');
    }
    const keys = [];
    for (const item of itemsOf(pageData, 'items')) {
      try {
        keys.push(await rewrapRecoveryItem(item, hydratedSourceEntries));
      } catch (error) {
        skipped += 1;
        console.warn('Пропущено сообщение recovery', item.message_id, error.message);
      }
    }
    if (keys.length) {
      const result = await postRecoveryPackageWithRetry(source, keys);
      if (Number(result.accepted || 0) !== keys.length) {
        throw new Error('Сервер подтвердил неполный recovery-пакет');
      }
      accepted += keys.length;
    }
    afterSeq = Math.max(afterSeq, Number(pageData.last_seq || afterSeq));
    await setMeta(progressKey, { afterSeq, complete: false, updatedAt: Date.now() });
    if (pageData.has_more && afterSeq <= previousAfterSeq) {
      throw new Error('Recovery pagination не продвигается вперёд');
    }
    if (!pageData.has_more) break;
  }
  await deleteMeta(progressKey);
  return { accepted, skipped };
}

async function rewrapRecoveryItem(item, hydratedSourceEntries) {
  let rawMessageKey = null;
  for (const entry of hydratedSourceEntries) {
    try {
      rawMessageKey = await unwrapAesKeyBytes(item.key, entry.privateKey);
      break;
    } catch {
      // Пробуем предыдущую версию ключа источника.
    }
  }
  if (!rawMessageKey) throw new Error('Исходный конверт не снят ключами backup');
  const messageKey = await importAesKeyBytes(rawMessageKey);
  const plaintextBytes = await decryptBytes(
    messageKey,
    item.data,
    item.iv,
    additionalData(item.chat_id, item.client_msg_id, item.sender_device_id)
  );
  decodeMessagePayload(plaintextBytes, item.type);
  const wrapped = await wrapRawAesKey(rawMessageKey, state.deviceKey);
  const verification = await unwrapAesKeyBytes(wrapped.key, state.deviceKey.privateKey);
  if (!constantTimeEqualBytes(verification, rawMessageKey)) {
    throw new Error('Локальная проверка нового recovery-конверта не прошла');
  }
  return {
    message_id: canonicalUuid(item.message_id, 'message_id'),
    key: wrapped.key
  };
}

async function postRecoveryPackageWithRetry(sourceDeviceId, keys) {
  const body = {
    source_device_id: canonicalUuid(sourceDeviceId, 'source_device_id'),
    target_fingerprint: state.deviceKey.fingerprint,
    keys
  };
  try {
    return await api('/history/recovery', { method: 'POST', body });
  } catch (error) {
    if (!isOfflineLikeError(error)) throw error;
    await new Promise(resolve => setTimeout(resolve, 700));
    return api('/history/recovery', { method: 'POST', body, retry: false });
  }
}

async function deleteBackup() {
  if (!confirm('Удалить encrypted key backup текущего устройства?')) return;
  try {
    await api(`/devices/${encodeURIComponent(state.deviceId)}/key-backup`, { method: 'DELETE' });
    void refreshBackupList(false);
    els.backupStatus.textContent = 'Backup удалён';
  } catch (error) { showError(error); }
}

async function changePassword() {
  const current = els.currentPassword.value;
  const next = els.newPassword.value;
  const errors = validatePassword(next, state.user?.username || '');
  if (errors.length) {
    els.passwordStatus.textContent = errors.join('; ');
    return;
  }
  try {
    await api('/auth/change-password', {
      method: 'POST',
      body: { current_password: current, new_password: next }
    });
    els.passwordStatus.textContent = 'Пароль изменён. Все сессии отозваны, выполните вход снова.';
    setTimeout(() => void logout(), 1200);
  } catch (error) { showError(error); }
}

async function exportData() {
  try {
    const data = await api('/me/export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `amini-export-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    els.privacyStatus.textContent = 'Экспорт сформирован';
  } catch (error) { showError(error); }
}

async function deleteAccount() {
  if (!confirm('Удалить аккаунт и отозвать все устройства? Действие необратимое.')) return;
  try {
    await api('/me', { method: 'DELETE' });
    clearSessionMemory();
    await deleteMeta('sessionProfile');
    renderAuthVisibility();
    setNotice('Аккаунт удалён');
  } catch (error) { showError(error); }
}

async function detectAdminCapabilities() {
  state.capabilities = { admin: false, auditor: false };
  try {
    await api('/admin/users?limit=1');
    state.capabilities.admin = true;
    state.capabilities.auditor = true;
  } catch {
    try {
      await api('/audit?limit=1');
      state.capabilities.auditor = true;
    } catch {
      state.capabilities.auditor = false;
    }
  }
  els.adminTab.hidden = !(state.capabilities.admin || state.capabilities.auditor);
}

function normalizeAdminUser(raw) {
  const source = raw || {};
  return {
    ...source,
    id: source.id || source.ID || null,
    username: source.username || source.Username || '',
    role: source.role || source.Role || 'user',
    status: source.status || source.Status || 'active'
  };
}

async function loadAdminUsers(showErrors = false) {
  if (!state.capabilities.admin) return;
  try {
    const data = await api('/admin/users');
    renderAdminUsers(itemsOf(data, 'items', 'users').map(normalizeAdminUser));
  } catch (error) {
    if (showErrors) showError(error);
  }
}

function renderAdminUsers(users) {
  els.adminUsers.replaceChildren();
  for (const user of users) {
    const card = node('div', 'item-card');
    const title = node('div', 'item-title', `${user.username} · ${user.role || 'user'}`);
    const subtitle = node('div', 'item-subtitle', `${user.status || 'active'} · ${user.id}`);
    const actions = node('div', 'member-actions');
    if (user.id !== state.user.id) {
      actions.append(makeButton(user.status === 'blocked' ? 'Разблокировать' : 'Блокировать', () => void adminUserAction(user, user.status === 'blocked' ? 'unblock' : 'block')));
      actions.append(makeButton('Удалить', () => void adminUserAction(user, 'delete'), 'danger'));
    }
    card.append(title, subtitle, actions);
    els.adminUsers.append(card);
  }
}

async function adminUserAction(user, action) {
  if (action === 'delete' && !confirm(`Удалить пользователя ${user.username}?`)) return;
  try {
    await api(`/admin/users/${encodeURIComponent(user.id)}/${action}`, { method: 'POST' });
    await loadAdminUsers(false);
  } catch (error) { showError(error); }
}

function normalizeAuditItem(raw) {
  const source = raw || {};
  return {
    sequence: source.sequence ?? source.Sequence ?? null,
    occurred_at: source.occurred_at ?? source.OccurredAt ?? null,
    event_type: source.event_type || source.EventType || 'event',
    object_type: source.object_type || source.ObjectType || '',
    object_id: source.object_id || source.ObjectID || '',
    result: source.result || source.Result || '',
    request_id: source.request_id || source.RequestID || '',
    metadata: source.metadata || source.Metadata || {}
  };
}

async function loadAudit(showErrors = false, beforeSeq = null) {
  try {
    const params = new URLSearchParams({ limit: '200' });
    if (els.auditEventType.value.trim()) params.set('event_type', els.auditEventType.value.trim());
    if (els.auditRequestId.value.trim()) params.set('request_id', els.auditRequestId.value.trim());
    if (beforeSeq) params.set('before_seq', String(beforeSeq));
    const data = await api(`/audit?${params}`);
    renderAudit(itemsOf(data, 'items').map(normalizeAuditItem), Boolean(beforeSeq));
  } catch (error) {
    if (showErrors) showError(error);
  }
}

function renderAudit(items, append = false) {
  if (!append) els.auditList.replaceChildren();
  else els.auditList.querySelector('.audit-more')?.remove();
  for (const item of items) {
    const card = node('div', 'item-card');
    const objectInfo = [item.object_type && `${item.object_type} ${item.object_id}`, item.request_id && `req ${item.request_id}`]
      .filter(Boolean)
      .join(' · ');
    card.append(
      node('div', 'item-title', `${item.event_type} · ${item.result}`),
      node('div', 'item-subtitle', `${formatTime(item.occurred_at)} · seq ${item.sequence ?? ''}`),
      node('div', 'item-subtitle', objectInfo),
      node('div', 'item-subtitle', JSON.stringify(item.metadata || {}).slice(0, 300))
    );
    els.auditList.append(card);
  }
  const last = items[items.length - 1];
  if (items.length >= 200 && last?.sequence) {
    els.auditList.append(makeButton('Загрузить более старые записи', () => void loadAudit(true, last.sequence), 'audit-more load-more'));
  }
}

async function verifyAudit() {
  try {
    const data = await api('/audit/verify');
    els.auditOutput.textContent = `valid=${data.valid}, last_sequence=${data.last_sequence}`;
  } catch (error) { showError(error); }
}

async function loadMetrics() {
  try {
    els.auditOutput.textContent = await api('/admin/metrics', { responseType: 'text' });
  } catch (error) { showError(error); }
}
