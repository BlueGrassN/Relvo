// Keep the active selection even when the browser denies persistent storage.
export function appearancePreference<T extends string>(
  key: string, parse: (saved?: string | null) => T,
) {
  let current: T | undefined;
  const listeners = new Set<() => void>();
  function read(): T {
    if (current !== undefined) return current;
    try {
      return parse(globalThis.localStorage?.getItem(key));
    } catch {
      return parse(null);
    }
  }
  function select(value: T) {
    current = value;
    try {
      if (globalThis.localStorage) {
        globalThis.localStorage.setItem(key, value);
        current = undefined;
      }
    } catch {
      // Keep an in-memory choice while persistence is unavailable.
    }
    listeners.forEach(notify => notify());
  }
  function onStorage(event: StorageEvent) {
    if (event.key !== null && event.key !== key) return;
    if (event.storageArea !== window.localStorage) return;
    current = undefined;
    listeners.forEach(notify => notify());
  }
  function subscribe(notify: () => void) {
    if (!listeners.size && typeof window !== 'undefined') window.addEventListener('storage', onStorage);
    listeners.add(notify);
    return () => {
      listeners.delete(notify);
      if (!listeners.size && typeof window !== 'undefined') window.removeEventListener('storage', onStorage);
    };
  }
  return { read, select, subscribe };
}
