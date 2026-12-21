// What can this browser do? Used to choose between "write to disk" and "keep in memory".

// Limit for browsers without the File System Access API (Firefox, Safari).
// The whole output is held in memory there. This is a safe starting value; tune it after real tests.
export const MEMORY_CAP_BYTES = 200 * 1024 * 1024; // 200 MiB

export function detectCapabilities(g = globalThis) {
  return {
    // Chromium: the user picks a save location and we stream to it.
    fileSystemAccess: typeof g.showSaveFilePicker === 'function',
    worker: typeof g.Worker === 'function',
    secureContext: g.isSecureContext !== false && !!g.crypto?.subtle,
    memoryCapBytes: MEMORY_CAP_BYTES,
  };
}

export function formatBytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${i === 0 ? n : n.toFixed(n < 10 ? 1 : 0)} ${u[i]}`;
}
