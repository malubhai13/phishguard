import React from 'react';

export function ShieldLogo({ size = 22 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.6L4.8 5.5V11.5C4.8 16.3 7.9 20.5 12 21.9C16.1 20.5 19.2 16.3 19.2 11.5V5.5L12 2.6Z"
        fill="#1F3A30"
      />
      <path
        d="M9.1 12.1L11.1 14.1L15.1 9.9"
        stroke="#F6F4EF"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="17.8" cy="6.2" r="2.6" fill="#C45A3B" stroke="#F7F4EE" strokeWidth="1.2" />
    </svg>
  );
}

export function UnderlineAccent() {
  return (
    <svg
      className="title-underline"
      viewBox="0 0 120 12"
      fill="none"
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <path
        d="M2 8.5C28 3.2 72 2.2 118 7.5"
        stroke="#C45A3B"
        strokeWidth="3.2"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function IconCheckCircle({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="9.5" />
      <path d="M8.5 12.3L10.8 14.6L15.6 9.8" />
    </svg>
  );
}

export function IconAlertTriangle({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3.8L2.8 20H21.2L12 3.8Z" />
      <path d="M12 9.5V14" />
      <circle cx="12" cy="17" r="0.7" fill="currentColor" />
    </svg>
  );
}

export function IconShieldAlert({ size = 20 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2.8L5 5.6V11.5C5 16.2 8 20.4 12 21.8C16 20.4 19 16.2 19 11.5V5.6L12 2.8Z" />
      <path d="M12 8.2V12.6" />
      <circle cx="12" cy="15.8" r="0.75" fill="currentColor" />
    </svg>
  );
}

export function IconArrowLeft({ size = 15 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M19 12H5" />
      <path d="M11 18L5 12L11 6" />
    </svg>
  );
}

export function IconDownload({ size = 14 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3v12" />
      <path d="M7 10l5 5 5-5" />
      <path d="M4 20h16" />
    </svg>
  );
}
