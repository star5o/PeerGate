import React from 'react';

export function PeerGateLogo({ className = 'h-8 w-8' }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" className={className} aria-label="PeerGate Logo">
      <defs>
        <linearGradient id="pg-bg" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#0F121D" />
          <stop offset="55%" stopColor="#141B2D" />
          <stop offset="100%" stopColor="#0E2028" />
        </linearGradient>
        <linearGradient id="pg-bridge" x1="0%" y1="50%" x2="100%" y2="50%">
          <stop offset="0%" stopColor="#818CF8" />
          <stop offset="50%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#34D399" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="14" fill="url(#pg-bg)" />
      <path d="M20 46V28.5a12 12 0 0 1 24 0V46" stroke="#F8FAFC" strokeWidth="4.8" strokeLinecap="round" />
      <path d="M12 37Q32 23.5 52 37" stroke="url(#pg-bridge)" strokeWidth="3.2" strokeLinecap="round" />
      <circle cx="12" cy="37" r="3.8" fill="#FFFFFF" />
      <circle cx="12" cy="37" r="2.2" fill="#6366F1" />
      <circle cx="52" cy="37" r="3.8" fill="#FFFFFF" />
      <circle cx="52" cy="37" r="2.2" fill="#10B981" />
    </svg>
  );
}
