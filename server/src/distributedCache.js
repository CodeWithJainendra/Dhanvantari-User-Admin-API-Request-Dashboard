const DEFAULT_NAMESPACE = 'oauth';

function nowMs() {
  return Date.now();
}

function memoryEntry(value, ttlMs) {
  return {
    value,
    expiresAt: ttlMs > 0 ? nowMs() + ttlMs : 0
  };
}

export function createDistributedCache({ namespace = DEFAULT_NAMESPACE } = {}) {
  const memory = new Map();
  let redisClient = null;
  let redisReady = false;

  function namespaced(key) {
    return `${namespace}:${String(key || '')}`;
  }

  function memoryCleanup() {
    const now = nowMs();
    for (const [key, entry] of memory.entries()) {
      if (entry?.expiresAt && entry.expiresAt <= now) {
        memory.delete(key);
      }
    }
  }

  async function init() {
    const redisUrl = String(process.env.REDIS_URL || '').trim();
    if (!redisUrl) {
      return;
    }
    try {
      const { createClient } = await import('redis');
      redisClient = createClient({
        url: redisUrl,
        socket: {
          connectTimeout: 4000,
          reconnectStrategy: () => false
        }
      });
      redisClient.on('error', () => {
        redisReady = false;
      });
      await Promise.race([
        redisClient.connect(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Redis connect timeout')), 5000))
      ]);
      redisReady = true;
    } catch {
      redisClient = null;
      redisReady = false;
      if (redisUrl) {
        console.warn('[security] REDIS_URL is set but redis client is unavailable. Falling back to in-memory cache.');
      }
    }
  }

  async function get(key) {
    const id = namespaced(key);
    if (redisReady && redisClient) {
      return redisClient.get(id);
    }
    memoryCleanup();
    const entry = memory.get(id);
    if (!entry) return null;
    return entry.value;
  }

  async function set(key, value, ttlMs = 0) {
    const id = namespaced(key);
    const normalized = String(value ?? '');
    if (redisReady && redisClient) {
      if (ttlMs > 0) {
        await redisClient.set(id, normalized, { PX: ttlMs });
      } else {
        await redisClient.set(id, normalized);
      }
      return true;
    }
    memory.set(id, memoryEntry(normalized, ttlMs));
    return true;
  }

  async function del(key) {
    const id = namespaced(key);
    if (redisReady && redisClient) {
      await redisClient.del(id);
      return;
    }
    memory.delete(id);
  }

  async function setIfAbsent(key, value, ttlMs = 0) {
    const id = namespaced(key);
    const normalized = String(value ?? '');
    if (redisReady && redisClient) {
      const result = await redisClient.set(id, normalized, ttlMs > 0 ? { PX: ttlMs, NX: true } : { NX: true });
      return result === 'OK';
    }
    memoryCleanup();
    if (memory.has(id)) {
      return false;
    }
    memory.set(id, memoryEntry(normalized, ttlMs));
    return true;
  }

  async function incrWithWindow(key, windowMs) {
    const id = namespaced(key);
    if (redisReady && redisClient) {
      const count = await redisClient.incr(id);
      if (count === 1) {
        await redisClient.pExpire(id, windowMs);
      }
      return Number(count || 0);
    }
    memoryCleanup();
    const current = memory.get(id);
    const count = Number(current?.value || 0) + 1;
    memory.set(id, memoryEntry(String(count), windowMs));
    return count;
  }

  return {
    init,
    get,
    set,
    del,
    setIfAbsent,
    incrWithWindow,
    isRedisBacked() {
      return redisReady && Boolean(redisClient);
    }
  };
}
