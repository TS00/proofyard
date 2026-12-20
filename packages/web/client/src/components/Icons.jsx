export function IconSun({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <circle cx="8" cy="8" r="3" />
      <path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4" />
    </svg>
  );
}

export function IconMoon({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="M13 9.8A5.5 5.5 0 0 1 6.2 3a5.5 5.5 0 1 0 6.8 6.8Z" />
    </svg>
  );
}

export function IconShield({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <path d="M8 1.5 13.5 3.6v4.1c0 3.3-2.3 5.7-5.5 6.8C4.8 13.4 2.5 11 2.5 7.7V3.6L8 1.5Z" />
      <path d="m5.5 8.1 1.7 1.7 3.4-3.6" />
    </svg>
  );
}

export function IconChain({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <rect x="1.5" y="5.5" width="5" height="5" />
      <rect x="9.5" y="5.5" width="5" height="5" />
      <path d="M6.5 8h3" />
    </svg>
  );
}

export function IconTerminal({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="m3 4.5 3.5 3.5L3 11.5M8 11.5h5" />
    </svg>
  );
}

export function IconCopy({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <rect x="5" y="5" width="8.5" height="8.5" />
      <path d="M11 5V2.5H2.5V11H5" />
    </svg>
  );
}

export function IconCheck({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
      <path d="m3 8.5 3.2 3.2L13 4.5" />
    </svg>
  );
}

export function IconClose({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
      <path d="M3.5 3.5 12.5 12.5M12.5 3.5 3.5 12.5" />
    </svg>
  );
}

export function IconArrowRight({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="M3 8h10M9.2 4.2 13 8l-3.8 3.8" />
    </svg>
  );
}

export function IconKey({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <circle cx="5.2" cy="8" r="2.7" />
      <path d="M7.9 8H14.5M11.5 8v2.4M13.5 8v1.8" />
    </svg>
  );
}

export function IconDownload({ className = 'hud-ico' }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="M8 2.5v8M4.8 7.5 8 10.7l3.2-3.2M2.5 13h11" />
    </svg>
  );
}

export function EngineIcon({ verifier, className = 'engine-ico' }) {
  const key = String(verifier || '').toLowerCase();
  if (key === 'kani') {
    return (
      <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
        <polygon points="8,1.6 13.8,4.9 13.8,11.1 8,14.4 2.2,11.1 2.2,4.9" />
        <path d="M8 1.6v12.8M2.2 4.9 8 8l5.8-3.1" />
      </svg>
    );
  }
  if (key === 'verus') {
    return (
      <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
        <polygon points="8,1.5 14.5,8 8,14.5 1.5,8" />
        <path d="m5.3 8.1 1.8 1.8 3.6-3.7" />
      </svg>
    );
  }
  if (key === 'cbmc') {
    return (
      <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
        <rect x="3.5" y="3.5" width="9" height="9" />
        <path d="M6 1.5v2M10 1.5v2M6 12.5v2M10 12.5v2M1.5 6h2M1.5 10h2M12.5 6h2M12.5 10h2" />
      </svg>
    );
  }
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true">
      <circle cx="8" cy="8" r="5.5" />
      <circle cx="8" cy="8" r="1.5" fill="currentColor" />
    </svg>
  );
}
