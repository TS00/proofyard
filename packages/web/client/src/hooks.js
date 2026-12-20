import { useEffect, useState } from 'react';

/** Runs `load` on mount and when `key` changes. Stale results are dropped. */
export function useAsync(load, key) {
  const [state, setState] = useState({ loading: true, data: null, error: null });
  useEffect(() => {
    let live = true;
    setState((s) => ({ ...s, loading: true, error: null }));
    load().then(
      (data) => live && setState({ loading: false, data, error: null }),
      (error) => live && setState({ loading: false, data: null, error }),
    );
    return () => {
      live = false;
    };
  }, [key]);
  return state;
}
