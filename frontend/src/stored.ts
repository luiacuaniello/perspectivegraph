// What this browser remembers for the reader: a name, a switch. A private window or a locked-down
// browser can refuse both calls, and the page then works as on a first visit.
export function stored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function store(key: string, value: string): void {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* not remembered */
  }
}
