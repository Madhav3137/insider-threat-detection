/**
 * SentinelAI API Client
 *
 * Configured Axios instance connecting to the FastAPI backend.
 * Secrets (GEMINI_API_KEY, MONGODB_URI) are strictly prohibited from frontend code.
 */

import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL
  ? `${import.meta.env.VITE_API_BASE_URL}/api/v1`
  : '/api/v1';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 30000,
});

// Request interceptor: Attach JWT bearer token from localStorage
apiClient.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('sentinel_token');
    if (token) {
      config.headers['Authorization'] = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor for consistent error extraction and handling 401
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const detail = String(error.response?.data?.detail || '');
    const isPasswordReauthFailure =
      String(error.config?.url || '').includes('/auth/account/delete') &&
      /incorrect password/i.test(detail);

    if (error.response?.status === 401 && !isPasswordReauthFailure) {
      // Clear expired / invalid token
      localStorage.removeItem('sentinel_token');
      localStorage.removeItem('sentinel_user');
      if (
        !window.location.pathname.startsWith('/login') &&
        !window.location.pathname.startsWith('/register')
      ) {
        window.location.href = '/login';
      }
    }

    const message =
      error.response?.data?.detail ||
      error.response?.data?.message ||
      error.message ||
      'An unexpected error occurred while communicating with the server.';
    const apiError = new Error(message);
    apiError.status = error.response?.status;
    apiError.response = error.response;
    return Promise.reject(apiError);
  }
);

// -----------------------------------------------------------------------------
// Authentication API
// -----------------------------------------------------------------------------

export const authLogin = async (email, password) => {
  const res = await apiClient.post('/auth/login', { email, password });
  return res.data;
};

export const authRegister = async (name, email, password) => {
  const res = await apiClient.post('/auth/register', { name, email, password });
  return res.data;
};

export const authVerifyEmail = async (email, otp) => {
  const res = await apiClient.post('/auth/verify-email', { email, otp });
  return res.data;
};

export const authResendOtp = async (email) => {
  const res = await apiClient.post('/auth/resend-otp', { email });
  return res.data;
};

export const authDeleteAccount = async (password, confirmation) => {
  const res = await apiClient.post('/auth/account/delete', { password, confirmation });
  return res.data;
};

export const authMe = async () => {
  const res = await apiClient.get('/auth/me');
  return res.data;
};

export const authLogout = async () => {
  try {
    await apiClient.post('/auth/logout');
  } catch {
    // Ignore error if already logged out or server unreachable
  } finally {
    localStorage.removeItem('sentinel_token');
    localStorage.removeItem('sentinel_user');
  }
};

// -----------------------------------------------------------------------------
// User Management API (Admin only)
// -----------------------------------------------------------------------------

export const getUsers = async (params = {}) => {
  const res = await apiClient.get('/users', { params });
  return res.data;
};

export const updateUserRole = async (userId, role) => {
  const res = await apiClient.patch(`/users/${userId}/role`, { role });
  return res.data;
};

export const updateUserStatus = async (userId, isActive) => {
  const res = await apiClient.patch(`/users/${userId}/status`, { is_active: isActive });
  return res.data;
};

// -----------------------------------------------------------------------------
// Health & System API
// -----------------------------------------------------------------------------

export const getHealth = async () => {
  const res = await apiClient.get('/health');
  return res.data;
};

// -----------------------------------------------------------------------------
// Model & Pipeline Telemetry API
// -----------------------------------------------------------------------------

export const getModelInfo = async () => {
  const res = await apiClient.get('/model/info');
  return res.data;
};

export const predictAnomaly = async (payload) => {
  const res = await apiClient.post('/detection/predict', payload);
  return res.data;
};

// -----------------------------------------------------------------------------
// Alert Management API
// -----------------------------------------------------------------------------

export const getAlerts = async (params = {}) => {
  const res = await apiClient.get('/alerts', { params });
  return res.data;
};

export const getAlertStats = async () => {
  const res = await apiClient.get('/alerts/stats');
  return res.data;
};

export const getAlert = async (alertId) => {
  const res = await apiClient.get(`/alerts/${alertId}`);
  return res.data;
};

export const updateAlertStatus = async (alertId, status) => {
  const res = await apiClient.patch(`/alerts/${alertId}/status`, { status });
  return res.data;
};

// -----------------------------------------------------------------------------
// AI Threat Reasoning & Incident Brief API
// -----------------------------------------------------------------------------

export const explainAlert = async (alertId, regenerate = false) => {
  const res = await apiClient.post(`/alerts/${alertId}/explain`, null, {
    params: regenerate ? { regenerate: true } : undefined,
  });
  return res.data;
};

export const explainIncidentDirect = async (payload) => {
  const res = await apiClient.post('/ai/explain', payload);
  return res.data;
};

// -----------------------------------------------------------------------------
// Insider Threat Simulator API
// -----------------------------------------------------------------------------

export const getSimulationScenarios = async () => {
  const res = await apiClient.get('/simulator/scenarios');
  return res.data;
};

export const runSimulation = async (scenario, userId = 'SIM_USER_001') => {
  const res = await apiClient.post('/simulator/run', { scenario, user_id: userId });
  return res.data;
};

export const runLiveSimulation = async (scenario = 'multi_action_risk', userId = 'SIM_USER_001') => {
  const res = await apiClient.post('/simulator/run-live', { scenario, user_id: userId });
  return res.data;
};

export const resetSimulation = async () => {
  const res = await apiClient.post('/simulator/reset');
  return res.data;
};

// -----------------------------------------------------------------------------
// CERT Telemetry Ingestion & Batch Detection API
// -----------------------------------------------------------------------------

export const uploadIngestionFile = async (formData) => {
  const res = await apiClient.post('/ingestion/upload', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
  });
  return res.data;
};

export const getIngestionJobs = async (params = {}) => {
  const res = await apiClient.get('/ingestion/jobs', { params });
  return res.data;
};

export const getIngestionJob = async (ingestionId) => {
  const res = await apiClient.get(`/ingestion/jobs/${ingestionId}`);
  return res.data;
};

export const processIngestionJob = async (ingestionId) => {
  const res = await apiClient.post(`/ingestion/${ingestionId}/process`);
  return res.data;
};

export const getDetectionJobs = async (params = {}) => {
  const res = await apiClient.get('/ingestion/detection/jobs', { params });
  return res.data;
};

// -----------------------------------------------------------------------------
// User Behavioral Analytics & Profile API (Phase 12)
// -----------------------------------------------------------------------------

export const getUserAnalyticsList = async (params = {}) => {
  const res = await apiClient.get('/users/analytics', { params });
  return res.data;
};

export const getUserProfile = async (userId) => {
  const res = await apiClient.get(`/users/${userId}`);
  return res.data;
};

export const getUserBaseline = async (userId) => {
  const res = await apiClient.get(`/users/${userId}/behavior`);
  return res.data;
};

export const getUserAlerts = async (userId, params = {}) => {
  const res = await apiClient.get(`/users/${userId}/alerts`, { params });
  return res.data;
};

export const getUserTimeline = async (userId, params = {}) => {
  const res = await apiClient.get(`/users/${userId}/timeline`, { params });
  return res.data;
};

export const getUserRiskTrend = async (userId, windowOrDays = '30d') => {
  const windowParam =
    typeof windowOrDays === 'number' ? `${windowOrDays}d` : (windowOrDays || 'all');
  const res = await apiClient.get(`/users/${userId}/risk-trend`, {
    params: { window: windowParam },
  });
  return res.data;
};

export const getUserFeatureDeviations = async (userId) => {
  const res = await apiClient.get(`/users/${userId}/feature-deviations`);
  return res.data;
};

// -----------------------------------------------------------------------------
// Case & Incident Management API (Phase 13A)
// -----------------------------------------------------------------------------

export const getCases = async (params = {}) => {
  const res = await apiClient.get('/cases', { params });
  return res.data;
};

export const getCase = async (caseId, params = {}) => {
  const res = await apiClient.get(`/cases/${caseId}`, { params });
  return res.data;
};

export const getCaseStats = async () => {
  const res = await apiClient.get('/cases/stats');
  return res.data;
};

export const createCase = async (payload) => {
  const res = await apiClient.post('/cases', payload);
  return res.data;
};

export const createCaseFromAlert = async (alertId, payload = {}) => {
  const res = await apiClient.post(`/alerts/${alertId}/case`, payload);
  return res.data;
};

export const updateCaseStatus = async (caseId, status, reason = null) => {
  const res = await apiClient.patch(`/cases/${caseId}/status`, { status, reason });
  return res.data;
};

export const assignCase = async (caseId, assignedUserId, notes = null) => {
  const res = await apiClient.patch(`/cases/${caseId}/assign`, {
    assigned_to_user_id: assignedUserId,
    notes,
  });
  return res.data;
};

export const addCaseNote = async (caseId, text) => {
  const res = await apiClient.post(`/cases/${caseId}/notes`, { text });
  return res.data;
};

export const linkAlertToCase = async (caseId, alertId) => {
  const res = await apiClient.post(`/cases/${caseId}/alerts/${alertId}`);
  return res.data;
};

export const unlinkAlertFromCase = async (caseId, alertId) => {
  const res = await apiClient.delete(`/cases/${caseId}/alerts/${alertId}`);
  return res.data;
};

export const resolveCase = async (caseId, resolutionType, summary, notes = null) => {
  const res = await apiClient.post(`/cases/${caseId}/resolve`, {
    resolution_type: resolutionType,
    summary,
    notes,
  });
  return res.data;
};

export const closeCase = async (caseId) => {
  const res = await apiClient.post(`/cases/${caseId}/close`);
  return res.data;
};

export const reopenCase = async (caseId, reason) => {
  const res = await apiClient.post(`/cases/${caseId}/reopen`, { reason });
  return res.data;
};

// Phase 14A/C/D: Advanced AI Investigation API helpers
export const investigateCase = async (caseId, forceRegenerate = false) => {
  const res = await apiClient.post(
    `/cases/${caseId}/investigate`,
    { force_regenerate: forceRegenerate },
    { params: { force_regenerate: forceRegenerate } }
  );
  return res.data;
};

export const getCaseInvestigation = async (caseId) => {
  const res = await apiClient.get(`/cases/${caseId}/investigate`);
  return res.data;
};

export const generateCaseInvestigation = async (caseId, forceRegenerate = false) => {
  return investigateCase(caseId, forceRegenerate);
};

export const getCaseChecklist = async (caseId) => {
  const res = await apiClient.get(`/cases/${caseId}/checklist`);
  return res.data;
};

export const updateCaseChecklistStep = async (caseId, payload) => {
  const res = await apiClient.patch(`/cases/${caseId}/checklist`, payload);
  return res.data;
};

// Phase 14B: RAG Knowledge Base API helpers
export const getRAGDocuments = async (params = {}) => {
  const res = await apiClient.get('/rag/documents', { params });
  return res.data;
};

export const getRAGDocument = async (documentId) => {
  const res = await apiClient.get(`/rag/documents/${documentId}`);
  return res.data;
};

export const uploadRAGDocument = async (formData) => {
  const res = await apiClient.post('/rag/documents', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  });
  return res.data;
};

export const deleteRAGDocument = async (documentId) => {
  const res = await apiClient.delete(`/rag/documents/${documentId}`);
  return res.data;
};

export const searchRAGKnowledge = async (query, topK = 5, filters = {}) => {
  const res = await apiClient.post('/rag/search', {
    query,
    top_k: topK,
    ...filters,
  });
  return res.data;
};

export const getRAGHealth = async () => {
  const res = await apiClient.get('/rag/health');
  return res.data;
};

export default apiClient;



