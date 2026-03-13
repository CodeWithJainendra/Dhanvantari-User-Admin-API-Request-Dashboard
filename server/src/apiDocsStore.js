import crypto from 'node:crypto';
import { readDb, updateDb } from './localDb.js';

const apiCatalog = [
  {
    sectionKey: 'doctors',
    title: 'Doctors API',
    endpoints: [
      {
        key: 'doctors.list',
        method: 'GET',
        path: '/api/doctors/list',
        title: 'Get All Doctors',
        description: 'Retrieve a paginated list of all registered doctors.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success', total_count: 120, returned_count: 20 },
          data: [{ doctor_id: 1, first_name: 'John', specialization: 'Cardiology', city: 'Mumbai' }]
        }
      },
      {
        key: 'doctors.search',
        method: 'POST',
        path: '/api/doctors/search',
        title: 'Search Doctors',
        description: 'Search doctors with free-text/field filters and optional geo radius.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success', total_count: 8, returned_count: 5 },
          data: [{ doctor_id: 42, first_name: 'Asha', city: 'Mumbai', distance: 4.2 }]
        }
      },
      {
        key: 'doctors.nearby',
        method: 'POST',
        path: '/api/doctors/nearby',
        title: 'Find Nearby Doctors',
        description: 'Return doctors in a radius sorted by proximity.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success' },
          data: [{ doctor_id: 12, first_name: 'Leena', specialization: 'Dermatology', distance: 3.5 }]
        }
      }
    ]
  },
  {
    sectionKey: 'authentication',
    title: 'Authentication API',
    endpoints: [
      {
        key: 'auth.signup',
        method: 'POST',
        path: '/api/auth/signup',
        title: 'Signup (Register Doctor)',
        description: 'Register a new doctor and return JWT token.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          message: 'Doctor registered successfully',
          data: { doctor_id: 1, token: 'jwt-token' }
        }
      },
      {
        key: 'auth.login',
        method: 'POST',
        path: '/api/auth/login',
        title: 'Login',
        description: 'Authenticate doctor and return JWT token.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          message: 'Login successful',
          data: { doctor_id: 1, token: 'jwt-token' }
        }
      },
      {
        key: 'auth.changePassword',
        method: 'PUT',
        path: '/api/auth/change-password',
        title: 'Change Password',
        description: 'Change authenticated doctor password.',
        auth: 'Bearer Token Required',
        sampleResponse: {
          success: true,
          message: 'Password changed successfully'
        }
      },
      {
        key: 'auth.updateProfile',
        method: 'PUT',
        path: '/api/auth/update-profile',
        title: 'Update Profile',
        description: 'Update doctor profile fields.',
        auth: 'Bearer Token Required',
        sampleResponse: {
          success: true,
          message: 'Profile updated successfully'
        }
      },
      {
        key: 'auth.logout',
        method: 'POST',
        path: '/api/auth/logout',
        title: 'Logout',
        description: 'Stateless logout acknowledgement.',
        auth: 'Bearer Token Required',
        sampleResponse: {
          success: true,
          message: 'Logout successful. Remove token from client storage.'
        }
      },
      {
        key: 'auth.publicKey',
        method: 'GET',
        path: '/api/auth/public-key',
        title: 'Get Public Key',
        description: 'Fetch RSA public key for encrypted login payload.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: { publicKey: '-----BEGIN PUBLIC KEY-----...' }
        }
      }
    ]
  },
  {
    sectionKey: 'appointments',
    title: 'Appointment API',
    endpoints: [
      {
        key: 'appointments.book',
        method: 'POST',
        path: '/api/appointments/book',
        title: 'Book Appointment',
        description: 'Book appointment for schedule/date/time with validations.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          message: 'Appointment booked successfully',
          data: { appointment_id: 'uuid', booking_reference: 'AB12CD34EF' }
        }
      },
      {
        key: 'appointments.list',
        method: 'GET',
        path: '/api/appointments',
        title: 'List Appointments',
        description: 'List appointments with filters, sorting, pagination.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: [{ appointment_id: 'uuid', appointment_date: '2024-06-10', appointment_time: '10:30' }],
          pagination: { current_page: 1, total_pages: 3 }
        }
      },
      {
        key: 'appointments.availableSlots',
        method: 'GET',
        path: '/api/appointments/schedule/:schedule_id/available-slots',
        title: 'Get Available Time Slots',
        description: 'Get available slots for schedule/date.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: { date: '2024-06-10', available_slots: [{ time: '09:00' }] }
        }
      },
      {
        key: 'appointments.byReference',
        method: 'GET',
        path: '/api/appointments/reference/:booking_reference',
        title: 'Get Appointment by Booking Reference',
        description: 'Fetch appointment by booking reference.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: { appointment_id: 'uuid', booking_reference: 'AB12CD34EF' }
        }
      },
      {
        key: 'appointments.byId',
        method: 'GET',
        path: '/api/appointments/:appointment_id',
        title: 'Get Appointment by ID',
        description: 'Retrieve appointment details with doctor + schedule info.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: { appointment_id: 'uuid', doctor: { first_name: 'John' } }
        }
      },
      {
        key: 'appointments.patients',
        method: 'GET',
        path: '/api/appointments/patients',
        title: 'Get Patients',
        description: 'Return unique patients derived from appointments.',
        auth: 'No Authentication Required',
        sampleResponse: {
          success: true,
          data: [{ patient_id: '12-3456-7890-1234', patient_name: 'Asha Patil', total_visits: 3 }]
        }
      }
    ]
  },
  {
    sectionKey: 'prescription',
    title: 'Prescription API',
    endpoints: [
      {
        key: 'prescription.asr',
        method: 'POST',
        path: '/prescription/asr',
        title: 'ASR Audio to Text',
        description: 'Transcribe uploaded audio to text.',
        auth: 'None',
        sampleResponse: {
          text: 'Patient has fever and cough since 3 days.'
        }
      },
      {
        key: 'prescription.struct',
        method: 'POST',
        path: '/prescription/struct',
        title: 'Structure Prescription Text',
        description: 'Convert unstructured text into structured JSON.',
        auth: 'None',
        sampleResponse: {
          response: { prescription: { diagnosis: 'Viral fever suspected', medicines: [{ name: 'Paracetamol' }] } }
        }
      },
      {
        key: 'prescription.generate',
        method: 'POST',
        path: '/prescription/generate-prescription',
        title: 'Generate Prescription PDF',
        description: 'Generate and stream prescription PDF.',
        auth: 'None',
        sampleResponse: {
          contentType: 'application/pdf',
          message: 'Binary PDF stream response'
        }
      },
      {
        key: 'prescription.upload',
        method: 'POST',
        path: '/prescription/upload/:abhaId',
        title: 'Upload Prescription File',
        description: 'Upload prescription file mapped to ABHA ID.',
        auth: 'None',
        sampleResponse: {
          success: true,
          data: { abhaId: 'ABHA123456789', filename: 'prescription.pdf' }
        }
      }
    ]
  },
  {
    sectionKey: 'schedule',
    title: 'Schedule API',
    endpoints: [
      {
        key: 'schedule.create',
        method: 'POST',
        path: '/api/schedules/create',
        title: 'Create Schedule',
        description: 'Create doctor schedule with working days and duration.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success', message: 'Schedule created successfully' },
          data: { schedule_id: 'uuid', doctor_id: 1 }
        }
      },
      {
        key: 'schedule.autoCreate',
        method: 'POST',
        path: '/api/schedules/auto-create',
        title: 'Create Auto-Recurring Schedule',
        description: 'Create recurring template and auto-generate schedules.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success' },
          data: { recurring_schedule: { recurring_id: 'uuid' }, initial_generation: { schedules_created: 14 } }
        }
      },
      {
        key: 'schedule.getRecurring',
        method: 'GET',
        path: '/api/schedules/recurring/doctor/:doctor_id',
        title: 'Get Recurring Schedule',
        description: 'Retrieve active recurring template for doctor.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success' },
          data: { recurring_schedule: { recurring_id: 'uuid', doctor_id: 1 } }
        }
      },
      {
        key: 'schedule.getDoctorSchedules',
        method: 'GET',
        path: '/api/schedules/doctor/:doctor_id',
        title: 'Get Doctor Schedules',
        description: 'List active schedules and recurring templates for doctor.',
        auth: 'No Authentication Required',
        sampleResponse: {
          meta: { status: 'success' },
          data: { schedules: [{ schedule_id: 'uuid' }] }
        }
      }
    ]
  },
  {
    sectionKey: 'telemedicine',
    title: 'Telemedicine API',
    endpoints: [
      {
        key: 'telemedicine.defaultRoom',
        method: 'GET',
        path: '/api/room',
        title: 'Get Default Test Room',
        description: 'Return static test room id.',
        auth: 'No Authentication Required',
        sampleResponse: { roomId: 'test_room' }
      },
      {
        key: 'telemedicine.newRoom',
        method: 'GET',
        path: '/api/room/new',
        title: 'Create New Room',
        description: 'Generate unique consultation room UUID.',
        auth: 'No Authentication Required',
        sampleResponse: { roomId: '470fdbd3-9012-4336-b5ff-69c8a04472be' }
      },
      {
        key: 'telemedicine.roomStatus',
        method: 'GET',
        path: '/api/room/:roomId/status',
        title: 'Check Room Status',
        description: 'Check room existence/occupancy.',
        auth: 'No Authentication Required',
        sampleResponse: { exists: true, full: false, participantCount: 1 }
      },
      {
        key: 'telemedicine.transcript',
        method: 'GET',
        path: '/doctor-api/api/transcript/:roomId',
        title: 'Get Chat Transcript',
        description: 'Read full transcript for consultation room.',
        auth: 'No Authentication Required',
        sampleResponse: {
          messages: [{ timestamp: '2026-02-19T10:30:00.000Z', senderName: 'Doctor', message: 'Hello' }]
        }
      },
      {
        key: 'telemedicine.chatSend',
        method: 'POST',
        path: '/doctor-api/api/chat/send',
        title: 'Send Chat Message',
        description: 'Persist and optionally relay chat message via socket.',
        auth: 'No Authentication Required',
        sampleResponse: { success: true, conversationId: 'conv_7_91430163512675', delivered: true }
      }
    ]
  }
];

const knownApiKeys = new Set(apiCatalog.flatMap((section) => section.endpoints.map((item) => item.key)));
const publicApiKeys = new Set([
  'doctors.list',
  'doctors.search',
  'doctors.nearby',
  'auth.signup',
  'auth.login',
  'auth.publicKey',
  'appointments.book',
  'appointments.list',
  'appointments.availableSlots',
  'appointments.byReference',
  'appointments.byId',
  'appointments.patients',
  'telemedicine.defaultRoom',
  'telemedicine.newRoom',
  'telemedicine.roomStatus'
]);

function normalizedUniqueKeys(keys) {
  return [...new Set((keys || []).map((item) => String(item || '').trim()).filter((key) => knownApiKeys.has(key)))];
}

function authTypeForKey(apiKey) {
  return publicApiKeys.has(apiKey) ? 'public' : 'bearer';
}

function authLabelForKey(apiKey) {
  return authTypeForKey(apiKey) === 'public'
    ? 'No Authentication Required'
    : 'Bearer Token Required';
}

function endpointMetaByKey(apiKey) {
  for (const section of apiCatalog) {
    const endpoint = section.endpoints.find((item) => item.key === apiKey);
    if (endpoint) {
      return {
        key: endpoint.key,
        title: endpoint.title,
        method: endpoint.method,
        path: endpoint.path,
        sectionKey: section.sectionKey,
        sectionTitle: section.title,
        authType: authTypeForKey(endpoint.key),
        auth: authLabelForKey(endpoint.key)
      };
    }
  }
  return null;
}

function publicRequestRecord(record) {
  return {
    id: record.id,
    userSub: record.userSub,
    userName: record.userName,
    userEmail: record.userEmail,
    apiKeys: record.apiKeys,
    status: record.status,
    createdAt: record.createdAt,
    resolvedAt: record.resolvedAt || null,
    resolvedBy: record.resolvedBy || null,
    note: record.note || null,
    resolutionNote: record.resolutionNote || null
  };
}

function withUserVisibility(section, visibleKeys, isAdmin, previewLimit = 3) {
  const endpoints = isAdmin ? section.endpoints : section.endpoints.slice(0, previewLimit);
  return {
    sectionKey: section.sectionKey,
    title: section.title,
    endpoints: endpoints.map((endpoint) => {
      const granted = isAdmin || visibleKeys.has(endpoint.key);
      return {
        ...endpoint,
        authType: authTypeForKey(endpoint.key),
        auth: authLabelForKey(endpoint.key),
        granted,
        responseVisible: granted,
        requiresRequest: !granted
      };
    })
  };
}

function toOpenApiPath(path) {
  return String(path).replace(/:([A-Za-z0-9_]+)/g, '{$1}');
}

function buildOpenApiPaths(sections) {
  const paths = {};

  for (const section of sections) {
    for (const endpoint of section.endpoints) {
      const path = toOpenApiPath(endpoint.path);
      const method = String(endpoint.method || 'get').toLowerCase();
      paths[path] = paths[path] || {};
      paths[path][method] = {
        tags: [section.title],
        summary: endpoint.title,
        description: endpoint.description,
        operationId: endpoint.key.replace(/[^\w]/g, '_'),
        security: authTypeForKey(endpoint.key) === 'bearer' ? [{ BearerAuth: [] }] : [],
        responses: {
          200: {
            description: 'Success',
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  example: endpoint.sampleResponse
                }
              }
            }
          }
        }
      };
    }
  }

  return paths;
}

export function getCatalogForUser(user) {
  const role = user?.role || 'user';
  const isAdmin = role === 'admin';
  const visibleKeys = new Set(isAdmin ? Array.from(knownApiKeys) : getGrantedApiKeys(user?.sub));

  const sections = apiCatalog.map((section) => withUserVisibility(section, visibleKeys, isAdmin));
  return {
    isAdmin,
    sections,
    grantedApiKeys: Array.from(visibleKeys)
  };
}

export function getOpenApiSpecForUser(user) {
  const role = user?.role || 'user';
  const isAdmin = role === 'admin';
  const visibleKeys = new Set(isAdmin ? Array.from(knownApiKeys) : getGrantedApiKeys(user?.sub));

  const sections = isAdmin
    ? apiCatalog
    : apiCatalog.map((section) => ({
      sectionKey: section.sectionKey,
      title: section.title,
      endpoints: section.endpoints.filter((endpoint) => visibleKeys.has(endpoint.key))
    })).filter((section) => section.endpoints.length > 0);

  return {
    openapi: '3.0.3',
    info: {
      title: isAdmin ? 'CDIS API Docs (Admin)' : 'CDIS API Docs (User Granted Access)',
      version: '1.0.0'
    },
    components: {
      securitySchemes: {
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT'
        }
      }
    },
    servers: [{ url: '/' }],
    paths: buildOpenApiPaths(sections)
  };
}

export function getGrantedApiKeys(userSub) {
  if (!userSub) return [];
  const db = readDb();
  const rawKeys = db.apiAccess?.[userSub]?.grantedApiKeys || [];
  return normalizedUniqueKeys(rawKeys);
}

function normalizeGrantedRecord(userSub, record, requestHistory = []) {
  const latestRequest = requestHistory[0] || null;
  const grantedApiKeys = normalizedUniqueKeys(record?.grantedApiKeys || []);

  return {
    userSub,
    userName: record?.userName || latestRequest?.userName || null,
    userEmail: record?.userEmail || latestRequest?.userEmail || null,
    grantedApiKeys,
    grantedApis: grantedApiKeys.map((apiKey) => endpointMetaByKey(apiKey)).filter(Boolean),
    totalGranted: grantedApiKeys.length,
    pendingRequestCount: requestHistory.filter((item) => item.status === 'pending').length,
    totalRequests: requestHistory.length,
    updatedAt: record?.updatedAt || latestRequest?.updatedAt || latestRequest?.createdAt || null
  };
}

export function getUserAccessRequests(userSub) {
  if (!userSub) return [];
  const db = readDb();
  const records = Object.values(db.apiAccessRequests || {})
    .filter((request) => request.userSub === userSub)
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));

  return records.map(publicRequestRecord);
}

export function listUserAccessProfiles() {
  const db = readDb();
  const allUserSubs = new Set([
    ...Object.keys(db.apiAccess || {}),
    ...Object.values(db.apiAccessRequests || {}).map((item) => item.userSub).filter(Boolean)
  ]);

  const profiles = [];
  for (const userSub of allUserSubs) {
    const requests = Object.values(db.apiAccessRequests || {})
      .filter((item) => item.userSub === userSub)
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
      .map(publicRequestRecord);

    const record = db.apiAccess?.[userSub] || { grantedApiKeys: [] };
    profiles.push(normalizeGrantedRecord(userSub, record, requests));
  }

  return profiles.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}

export function getUserAccessProfile(userSub) {
  if (!userSub) return null;
  const db = readDb();
  const requests = Object.values(db.apiAccessRequests || {})
    .filter((item) => item.userSub === userSub)
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
    .map(publicRequestRecord);

  if (!db.apiAccess?.[userSub] && requests.length === 0) {
    return null;
  }

  const base = normalizeGrantedRecord(userSub, db.apiAccess?.[userSub] || { grantedApiKeys: [] }, requests);
  return {
    ...base,
    requests
  };
}

export function revokeUserApiAccess(userSub, apiKey) {
  if (!userSub) {
    throw new Error('userSub is required');
  }
  const normalizedKey = String(apiKey || '').trim();
  if (!knownApiKeys.has(normalizedKey)) {
    throw new Error('Invalid apiKey');
  }

  let changed = false;
  updateDb((db) => {
    db.apiAccess = db.apiAccess || {};
    const current = db.apiAccess[userSub];
    if (!current) {
      return db;
    }

    const nextKeys = normalizedUniqueKeys(current.grantedApiKeys || []).filter((key) => key !== normalizedKey);
    if (nextKeys.length === (current.grantedApiKeys || []).length) {
      return db;
    }

    changed = true;
    db.apiAccess[userSub] = {
      ...current,
      grantedApiKeys: nextKeys,
      updatedAt: new Date().toISOString()
    };
    return db;
  });

  return changed;
}

export function createAccessRequest({ user, apiKeys, note }) {
  const userSub = user?.sub;
  if (!userSub) {
    throw new Error('Invalid session user');
  }

  const requestedKeys = normalizedUniqueKeys(apiKeys);
  if (requestedKeys.length === 0) {
    throw new Error('Select at least one valid API');
  }

  const granted = new Set(getGrantedApiKeys(userSub));
  const keysNeedingApproval = requestedKeys.filter((key) => !granted.has(key));
  if (keysNeedingApproval.length === 0) {
    throw new Error('All selected APIs are already granted');
  }

  let output = null;

  updateDb((db) => {
    db.apiAccessRequests = db.apiAccessRequests || {};

    const existingPending = Object.values(db.apiAccessRequests).find(
      (request) => request.userSub === userSub && request.status === 'pending'
    );

    const safeNote = String(note || '').trim().slice(0, 300);

    if (existingPending) {
      const mergedKeys = normalizedUniqueKeys([...(existingPending.apiKeys || []), ...keysNeedingApproval]);
      existingPending.apiKeys = mergedKeys;
      existingPending.note = safeNote || existingPending.note || null;
      existingPending.updatedAt = new Date().toISOString();
      output = publicRequestRecord(existingPending);
      return db;
    }

    const id = crypto.randomBytes(12).toString('hex');
    const now = new Date().toISOString();

    const request = {
      id,
      userSub,
      userName: user?.name || null,
      userEmail: user?.email || null,
      apiKeys: keysNeedingApproval,
      note: safeNote || null,
      status: 'pending',
      createdAt: now,
      updatedAt: now,
      resolvedAt: null,
      resolvedBy: null
    };

    db.apiAccessRequests[id] = request;
    output = publicRequestRecord(request);
    return db;
  });

  return output;
}

export function listAccessRequests(status = 'all') {
  const db = readDb();
  const rows = Object.values(db.apiAccessRequests || {});

  const filtered = status === 'all'
    ? rows
    : rows.filter((row) => row.status === status);

  return filtered
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
    .map(publicRequestRecord);
}

export function getPendingRequestCount() {
  const db = readDb();
  return Object.values(db.apiAccessRequests || {}).filter((request) => request.status === 'pending').length;
}

function resolveRequest(requestId, adminUserSub, status, resolutionNote = null) {
  let resolved = null;

  updateDb((db) => {
    db.apiAccessRequests = db.apiAccessRequests || {};
    db.apiAccess = db.apiAccess || {};

    const request = db.apiAccessRequests[requestId];
    if (!request || request.status !== 'pending') {
      return db;
    }

    const now = new Date().toISOString();
    request.status = status;
    request.resolvedAt = now;
    request.resolvedBy = adminUserSub || 'admin';
    request.updatedAt = now;
    request.resolutionNote = resolutionNote ? String(resolutionNote).trim().slice(0, 300) : null;

    if (status === 'approved') {
      const userSub = request.userSub;
      const current = db.apiAccess[userSub] || { grantedApiKeys: [], updatedAt: now };
      current.grantedApiKeys = normalizedUniqueKeys([...(current.grantedApiKeys || []), ...(request.apiKeys || [])]);
      current.userName = request.userName || current.userName || null;
      current.userEmail = request.userEmail || current.userEmail || null;
      current.updatedAt = now;
      db.apiAccess[userSub] = current;
    }

    resolved = publicRequestRecord(request);
    return db;
  });

  return resolved;
}

export function approveAccessRequest(requestId, adminUserSub, note = null) {
  return resolveRequest(requestId, adminUserSub, 'approved', note);
}

export function rejectAccessRequest(requestId, adminUserSub, note = null) {
  return resolveRequest(requestId, adminUserSub, 'rejected', note);
}
